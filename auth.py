import jwt
import time
from settings import (
    CLIENTS,
    CLIENT_ID_PATTERN,
    ISSUER,
    JWT_LIFE_SPAN,
    PUBLIC,
    DO_NOT_VERIFY_ACTIVITY_FOR_PERSONS,
    DO_NOT_VERIFY_ORGS_FOR_PERSONS,
    ALLOWED_STATE_REQUEST_KEYS,
    JWT_TYP_HEADERS
)
import lungo
from flask import current_app as app
import hmac
from urllib.parse import urlsplit, unquote, parse_qsl
from jti import create_jti, redeem_jti


def get_certificate_key(client_id, cert='private'):
    certificate = None
    file_name = CLIENTS.get(client_id).get('certificate')
    with open('certs/{}-{}.pem'.format(file_name, cert), 'rb') as f:
        certificate = f.read()

    return certificate


def _verify_client_id(client_id):
    if not isinstance(client_id, str):
        return False
    if bool(CLIENT_ID_PATTERN.fullmatch(client_id)) is True:
        try:
            for client, config in CLIENTS.items():
                if hmac.compare_digest(client_id, client):
                    return True
        except Exception as e:
            app.logger.exception('Error checking client_id: %s', e)
    return False


def _get_client_id_from_token(token):
    try:
        # Cannot verify wo client id
        claims = jwt.decode(token, options={"verify_signature": False}, algorithms=['RS256'])
        if _verify_client_id(claims.get('client_id')):
            return claims.get('client_id')

    except (jwt.exceptions.InvalidTokenError,
            jwt.exceptions.InvalidSignatureError,
            jwt.exceptions.InvalidIssuerError,
            jwt.exceptions.ExpiredSignatureError):
        app.logger.exception('Could not get client id from token (JWT)')
    except Exception as e:
        app.logger.exception("Could not get client id from token")

    return None


def generate_state(payload, expiry=JWT_LIFE_SPAN):
    """
    :return:
    """
    data = payload.copy()
    data['iss'] = ISSUER
    data['exp'] = int(time.time()) + expiry
    data['iat'] = int(time.time())
    # data['aud'] = data.get('client_id', '')
    data['jti'] = create_jti(expires_in=expiry)
    state = jwt.encode(data, key=get_certificate_key(data.get('client_id', '')), algorithm='RS256')

    return state


def decode_state(state):
    try:
        # Do not verify signature here, as we need to get the client_id first to get the public key
        claims = jwt.decode(state, options={"verify_signature": False}, algorithms=['RS256'])
        try:
            if _verify_client_id(claims.get('client_id')) is True:
                jwt.decode(jwt=state,
                           key=get_certificate_key(claims.get('client_id'), cert='public'),
                           issuer=ISSUER,
                           algorithms=['RS256'], options={"verify_signature": True})
                if redeem_jti(claims.get('jti')) is True:
                    return claims
        except (jwt.exceptions.InvalidTokenError,
                jwt.exceptions.InvalidSignatureError,
                jwt.exceptions.InvalidIssuerError,
                jwt.exceptions.ExpiredSignatureError) as e:
            app.logger.exception('Could not decode state (JWT Exception): %s', e)
        except Exception as e:
            app.logger.exception('Could not decode state (Unknown Exception): %s', e)

    except (jwt.exceptions.InvalidTokenError,
            jwt.exceptions.InvalidSignatureError,
            jwt.exceptions.InvalidIssuerError,
            jwt.exceptions.ExpiredSignatureError):
        app.logger.exception('Could not decode state (JWT Exception)')
    except Exception as e:
        app.logger.exception('Could not decode state (Unknown Exception)')

    raise Exception('Error decoding state')


class Auth:
    def __init__(self, client_id):

        self.person_id = None
        self.full_name = None
        self.first_name = None
        self.last_name = None
        self.email = None
        self.activities = []
        self.melwin_id = None

        self.client = None
        if self.verify_client_id(client_id) is False:
            raise ValueError('Invalid client_id')
        self.client_id = client_id
        self._set_client()
        self.decoded_token = None

    def _set_client(self):
        self.client = CLIENTS.get(self.client_id, None)

    def _get_client(self):
        return CLIENTS.get(self.client_id, {})

    def allow_non_members(self):
        if PUBLIC in CLIENTS[self.client_id]['activities']:
            return True

        return False

    def verify_activity(self) -> bool:
        """Check that person has activity according to client access"""

        if CLIENTS[self.client_id]['verify_activity'] is False:
            return True

        # If person allowed anyway:
        if self.person_id in DO_NOT_VERIFY_ACTIVITY_FOR_PERSONS:
            return True

        act_status, self.activities = lungo.get_activities(self.person_id)

        if act_status is True:

            if any(x in self.activities for x in CLIENTS[self.client_id]['activities']):
                return True

        # Allow ANY NIF member regardless of activity
        if self.allow_non_members() is True:
            return True

        return False

    def verify_org(self) -> bool:
        """Check that person has activity according to client access"""

        if CLIENTS[self.client_id]['verify_orgs'] is False:
            return True

        # If person allowed anyway:
        if self.person_id in DO_NOT_VERIFY_ORGS_FOR_PERSONS:
            return True

        status, self.orgs = lungo.get_orgs(self.person_id)

        if status is True:

            if any(x in self.orgs for x in CLIENTS[self.client_id]['orgs']):
                return True

        # Allow ANY NIF member regardless of org
        if self.allow_non_members() is True:
            return True

        return False

    def verify_client_id(self, client_id: str) -> bool:
        return _verify_client_id(client_id)

    def validate_redirect_uri(self, redirect_uri: str, has_state_or_pkce: bool = False) -> bool:
        """
        Use urllib to parse the users redirect_uri and compare to the clients
        Verify according to the RFC scheme
        :param redirect_uri:
        :param has_state_or_pkce:  defaults to False
        :return: bool
        """
        try:
            if not redirect_uri or not self.client.get('redirect_uri', None):
                raise ValueError("Missing user or client config redirect_uri.")

            user = urlsplit(redirect_uri)
            cfg = urlsplit(self.client.get('redirect_uri'))

            if not user.scheme or user.scheme != cfg.scheme:
                raise ValueError("Redirect scheme mismatch.")
            if not user.hostname or user.hostname != cfg.hostname:
                raise ValueError("Redirect hostname mismatch.")

            # RFC 6749 Section 3.1.2
            if user.username or user.password or user.fragment:
                raise ValueError("Credentials and fragments are forbidden in redirect_uri.")

            # We only allow 127.0.0.1 but RFC allows all
            is_loopback = cfg.hostname in {"127.0.0.1", "localhost", "::1"}
            if cfg.port is not None or not is_loopback:
                if user.port != cfg.port:
                    raise ValueError("Redirect port mismatch.")

            # Check for path traversal
            raw_path = user.path or "/"
            decoded_path = unquote(raw_path)
            if ".." in decoded_path.split("/") or "//" in decoded_path:
                raise ValueError("Path traversal is not allowed in redirect_uri.")

            # Have we configured for any path (ending with / or a distinct path /oauth/callback?)
            cfg_path = cfg.path or "/"
            is_prefix_match = cfg_path.endswith("/")
            if is_prefix_match:
                if not raw_path.startswith(cfg_path):
                    raise ValueError("Redirect path outside allowed prefix.")
            else:
                if raw_path != cfg_path:
                    raise ValueError("Redirect path must match client configured callback exactly.")

            # Check if the user supplied a query, client config query will always be none
            # Require a user suplpied state or challenge if query params are present
            # Allowed in RFC due to legacy clients
            # @TODO: only allow client supplied state?
            if user.query != cfg.query:
                # Allow extra query parameters ONLY if state or PKCE challenge is present
                if has_state_or_pkce is False:
                    raise ValueError("Query parameters in redirect_uri require state or code_challenge.")

                # Block reserved OAuth2 callback parameter names inside redirect_uri query
                reserved_params = {"code", "state", "error", "error_description", "error_uri"}
                query_keys = {k for k, _ in parse_qsl(user.query, keep_blank_values=True)}
                if bool(query_keys.intersection(reserved_params)) is True:
                    raise ValueError("Reserved OAuth2 parameters are not allowed inside redirect_uri.")

            return True

        except ValueError as e:
            app.logger.exception('Could not verify the user supplied redirect_uri against the clients allowed redirect_uri')
        except Exception as e:
            app.logger.exception('Verification of redirect_uri failed')

        return False

    def verify_scope(self, scope):
        if self.client is not None:
            if scope == self.client.get('scope', None):
                return True

        return False

    def verify_response_type(self, reponse_type):
        if self.client is not None:
            if reponse_type == self.client.get('response_type', None):
                return True

        return False

    def verify_client_secret(self, client_secret):
        if self.client is not None:
            if client_secret == self.client.get('client_secret', None):
                return True

        return False

    def verify_state(self, state):
        if self.client is not None:
            if len([x for x in ALLOWED_STATE_REQUEST_KEYS if x not in state.keys()]) == 0:
                return True

        return False

    def _get_melwin_id(self, person_id):
        try:
            melwin_status, self.melwin_id = lungo.get_melwin_id(person_id)
        except:
            self.melwin_id = None

    def _get_nif_api_person(self, person_id):
        from oidc import OIDC
        oidc = OIDC()
        return oidc.get_nif_api_person(self.person_id)

    def generate_access_token(self, expiry=JWT_LIFE_SPAN, state=None, token_type='code'):
        """
        “exp” (Expiration Time) Claim
        “nbf” (Not Before Time) Claim
        “iss” (Issuer) Claim
        “aud” (Audience) Claim
        “iat” (Issued At) Claim

        :return:
        """

        # Members return True (in membership api)
        _status, self.first_name, self.last_name, self.email = lungo.get_lungo_person(self.person_id)

        if _status is False:
            # If non-members is allowed:
            if self.allow_non_members() is True:
                _, self.first_name, self.last_name, self.email = self._get_nif_api_person(self.person_id)

        payload = {
            "iss": ISSUER,
            "exp": int(time.time()) + expiry,
            "iat": int(time.time()),
            "person_id": self.person_id,
            "melwin_id": self.melwin_id,
            "client_id": self.client_id,
            "full_name": self.first_name + ' ' + self.last_name,
            "first_name": self.first_name,
            "last_name": self.last_name,
            "email": self.email,
            "activities": self.activities,
            "jti": create_jti()
            # "scope": self.client.get('scope', 'read')
            # "aud": self.client_id,
        }

        if state is not None:
            payload['state'] = state

        access_token = jwt.encode(payload,
                                  get_certificate_key(client_id=self.client_id, cert='private'),
                                  algorithm='RS256',
                                  headers={"typ": JWT_TYP_HEADERS['code'] if token_type == 'code' else JWT_TYP_HEADERS['access_token']})

        return access_token

    def generate_refresh_token(self, expiry=JWT_LIFE_SPAN):
        """
        :return:
        """
        payload = {
            "iss": ISSUER,
            "sub": str(self.person_id),
            "exp": int(time.time()) + expiry,
            "iat": int(time.time()),
            "client_id": self.client_id,
            "person_id": self.person_id,
            "jti": create_jti(expiry)
        }
        refresh_token = jwt.encode(payload,
                                   get_certificate_key(client_id=self.client_id, cert='private'),
                                   algorithm='RS256',
                                   headers={"typ": JWT_TYP_HEADERS['refresh_token']})

        return refresh_token

    def generate_id_token(self, expiry=JWT_LIFE_SPAN):
        """
        “exp” (Expiration Time) Claim
        “nbf” (Not Before Time) Claim
        “iss” (Issuer) Claim
        “aud” (Audience) Claim
        “iat” (Issued At) Claim

        :return:
        """

        # Members return True (in membership api)
        _status, self.first_name, self.last_name, self.email = lungo.get_lungo_person(self.person_id)

        if _status is False:
            # If non-members is allowed:
            if self.allow_non_members() is True:
                _, self.first_name, self.last_name, self.email = self._get_nif_api_person(self.person_id)

        payload = {
            "iss": ISSUER,
            "exp": int(time.time()) + expiry,
            "iat": int(time.time()),
            "person_id": self.person_id,
            "melwin_id": self.melwin_id,
            "client_id": self.client_id,
            "full_name": self.first_name + ' ' + self.last_name,
            "first_name": self.first_name,
            "last_name": self.last_name,
            "email": self.email,
            "activities": self.activities,
            "aud": self.client_id,
            "sub": self.email,
            "jti": create_jti(expiry)
        }

        if CLIENTS[self.client_id].get('roles', False) is True:
            roles = []
            for org in CLIENTS[self.client_id].get('orgs', []):
                roles.extend(lungo.get_person_roles_in_org(self.person_id, org))
            roles.extend(lungo.get_person_roles_from_competences(self.person_id))
            payload['roles'] = roles

        id_token = jwt.encode(payload,
                              get_certificate_key(client_id=self.client_id, cert='private'),
                              algorithm='RS256',
                              headers={"typ": JWT_TYP_HEADERS['id_token']})

        return id_token

    def verify_token(self, token, token_type, verify_jti=True, audience=None):
        try:
            if token_type not in list(JWT_TYP_HEADERS.keys()):
                raise jwt.exceptions.InvalidTokenError("Unsupported JWT header key.")

            try:
                header = jwt.get_unverified_header(token)
            except jwt.InvalidTokenError as e:
                raise jwt.exceptions.InvalidTokenError("Malformed JWT header.") from e

            if header.get("typ") != JWT_TYP_HEADERS[token_type]:
                raise jwt.exceptions.InvalidTokenError(
                    f"Invalid token type: expected '{token_type}', got '{header.get('typ')}'."
                )

            self.decoded_token = jwt.decode(token,
                                            get_certificate_key(client_id=self.client_id, cert='public'),
                                            audience=audience,
                                            issuer=ISSUER,
                                            algorithms=['RS256'])
            if verify_jti is False:
                return True
            if redeem_jti(self.decoded_token.get('jti')) is True:
                return True

        except (jwt.exceptions.InvalidTokenError,
                jwt.exceptions.InvalidSignatureError,
                jwt.exceptions.InvalidIssuerError,
                jwt.exceptions.ExpiredSignatureError):
            app.logger.exception('Could not verify token')
        except Exception as e:
            app.logger.exception('Could not verify token (Unknown Exception): %s', e)
        return False

    def get_client_id_from_token(self, token):
        return _get_client_id_from_token(token)

    def refresh_token(self, token):

        try:
            decoded_token = jwt.decode(token,
                                       get_certificate_key(client_id=self.client_id, cert='public'),
                                       issuer=ISSUER,
                                       algorithms=['RS256'])
            if redeem_jti(decoded_token.get('jti')) is True:
                self.person_id = decoded_token.get('person_id', None)
                return self.generate_access_token()

        except (jwt.exceptions.InvalidTokenError,
                jwt.exceptions.InvalidSignatureError,
                jwt.exceptions.InvalidIssuerError,
                jwt.exceptions.ExpiredSignatureError):
            app.logger.exception('Could not refresh token')

        return False
