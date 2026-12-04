import json
import time
import urllib.parse as urlparse
from auth import Auth, generate_state, decode_state, _get_client_id_from_token, _verify_client_id
from flask import Flask, redirect, render_template, request, jsonify, send_file, abort
from urllib.parse import urlencode
from settings import (
    ERR,
    CLIENTS,
    ISSUER,
    CLIENT_BASE_URL,
    CLIENT_ID,
    ALLOWED_STATE_REQUEST_KEYS,
    JWT_TYP_HEADERS,
    LEGACY_CLIENTS_ALLOWED,
    SERVER_BASE_URL,
    SERVER_PROXY_SIGNING,
    SERVER_PROXY_AUTH,
    SERVER_PORT,
    SERVER_DEBUG,
    OIDC_PROTOCOL,
    OIDC_AUTH_URL,
    OIDC_TOKEN_URL,
    OIDC_USER_INFO_URL,
    OIDC_LOGOUT_URL,
    OIDC_CONFIG_URL,
    OIDC_USERINFO_CLAIMS,
    JWT_INTITAL,
    JWT_LIFE_SPAN

)
from io import BytesIO
from lungo import get_lungo_person, get_lungo_avatar
import logging
from oidc import OIDC

from pathlib import Path
import hmac
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
import base64

app = Flask(__name__)
app.logger.setLevel(logging.DEBUG)

from jti import init_db

init_db()


def _b64url_uint(val: int) -> str:
    """Convert integer to base64url without padding (for RSA n/e)."""
    byte_length = (val.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(val.to_bytes(byte_length, "big")).rstrip(b"=").decode("ascii")


def pem_to_jwk(pem_path: Path, kid: str) -> dict:
    with open(pem_path, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read(), backend=default_backend())

    numbers = public_key.public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _b64url_uint(numbers.n),
        "e": _b64url_uint(numbers.e),
    }


def process_redirect_uri(redirect_uri, new_entries, shebang=False):
    # Prepare the redirect URL
    url_parts = list(urlparse.urlparse(redirect_uri))

    if int(shebang) == 1:
        if url_parts[2].endswith('/'):
            url_parts[2] = '%s#!/' % url_parts[2]
        else:
            url_parts[2] = '%s/#!/' % url_parts[2]

    queries = dict(urlparse.parse_qsl(url_parts[4]))
    queries.update(new_entries)
    url_parts[4] = urlencode(queries)
    url = urlparse.urlunparse(url_parts)

    return url


def process_error(error, redirect_uri=None, shebang=0):
    """A simple redirect uri with oauth2 errors"""
    if ERR[error]['code'] >= 500 or redirect_uri is None:
        return render_template('error.html',
                               error_msg=ERR[error]['descr'],
                               error_code=ERR[error]['code']), ERR[error]['code']

    return redirect(process_redirect_uri(redirect_uri,
                                         {
                                             'error': error,
                                             'error_description': ERR[error]['descr']
                                         },
                                         shebang),
                    code=ERR[error]['code'])


@app.route('/.well-known/openid-configuration')
def openid_configuration():
    return jsonify({
        "issuer": ISSUER,
        "authorization_endpoint": f"{SERVER_BASE_URL}/{SERVER_PROXY_AUTH}",
        "token_endpoint": f"{SERVER_BASE_URL}/token",
        "userinfo_endpoint": f"{SERVER_BASE_URL}/userinfo",
        "introspection_endpoint": f"{SERVER_BASE_URL}/introspection",
        "jwks_uri": f"{SERVER_BASE_URL}/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
        "scopes_supported": ["read"],  # Only read supported so far in all clients leave rest out until implemented ["openid", "profile", "email"],
        "claims_supported": [
            "sub",
            "person_id",
            "melwin_id",
            "roles",
            "groups",
            "activities",
            "first_name",
            "last_name",
            "memberships",
            "competences",
            "name",
            "email",
            "email_verified"
        ],
    }), 200


@app.route('/.well-known/jwks.json')
def jwks_json():
    keys = []

    for client_id, client in CLIENTS.items():
        if client.get('publish_certificate_in_jwks', False) is not True:
            continue

        cert_base = client.get("certificate")
        if not cert_base:
            continue

        pem_path = Path("certs") / f"{cert_base}-public.pem"
        if not pem_path.is_file():
            continue

        # kid can be client_id or the certificate base name
        keys.append(pem_to_jwk(pem_path, kid=cert_base))

    return jsonify({"keys": keys}), 200


@app.route('/{}'.format(SERVER_PROXY_AUTH), methods=['GET'])
def oidc_proxy_chain():
    """
    The main entry point for OIDC

    Just check, build a state parameter then redirect; proxy chain

    :return:
    """
    try:
        # Parse input
        client_id = request.args.get('client_id', None)
        redirect_uri = request.args.get('redirect_uri', None)
        response_type = request.args.get('response_type', None)
        scope = request.args.get('scope', None)
        shebang = int(request.args.get('shebang', 0))
        # Support user supplied state @TODO implement in server state
        state = None  # request.args.get("state", None)
        # Support pkce @TODO implement in authorize and token, in RFC 7636 method defaults to plain but oauth 2.1 disregards and treats as S256 so allow only S256
        code_challenge = request.args.get("code_challenge", None)
        code_challenge_method = request.args.get("code_challenge_method", None)

        if None in [client_id, redirect_uri, response_type]:
            return process_error('invalid_request', redirect_uri=redirect_uri, shebang=shebang)
        # Instantiate auth
        _auth = Auth(client_id)
        if _auth._get_client() is None or len(_auth._get_client()) == 0:
            return process_error('invalid_request')

        # First verify redirect_uri
        if not _auth.verify_redirect_uri(redirect_uri, bool(state or code_challenge)):
            return process_error('invalid_request')

        if scope is None or _auth.verify_scope(scope) is False:
            return process_error('invalid_scope', redirect_uri=redirect_uri, shebang=shebang)

        if not _auth.verify_response_type(response_type):
            return process_error('invalid_request', redirect_uri=redirect_uri, shebang=shebang)

        _state = generate_state({
            k: request.args.get(k)
            for k in ALLOWED_STATE_REQUEST_KEYS
            if k in request.args
        }, JWT_INTITAL * 3)
        # NIF OIDC params
        params = {'client_id': CLIENT_ID,
                  'redirect_uri': '{}/{}'.format(SERVER_BASE_URL, SERVER_PROXY_SIGNING),
                  'state': _state,
                  'response_type': 'code',
                  'scope': 'openid roles web-origins'}

        return redirect(process_redirect_uri(OIDC_AUTH_URL, params), code=302)
    except Exception as e:
        app.logger.exception('Could not process OIDC proxy chain')

    return process_error('server_error')


@app.route('/{}'.format(SERVER_PROXY_SIGNING), methods=['GET'])
def oidc_ret():
    try:
        state = request.args.get('state')
        decoded_state = decode_state(state=state)
        client_state = decoded_state.get('state', None)

        _auth = Auth(client_id=decoded_state.get('client_id', None))

        oidc = OIDC()

        authz_status, authorization = oidc.get_authorization(code=request.args.get('code', None))

        if authz_status is True:
            user_status, user = oidc.get_user_info(token=authorization.get('access_token', None))

            if user_status is True:

                person_status, person_id = oidc.get_person_id(user.get('bp_id_sub', None))

                if person_status is True:

                    _auth.person_id = person_id

                    # Verify org!
                    if _auth.verify_org() is not True:
                        return process_error('access_denied',
                                             redirect_uri=decoded_state.get('redirect_uri', None),
                                             shebang=decoded_state.get('shebang', False))
                    # Verify activity!
                    if _auth.verify_activity() is not True:
                        return process_error('access_denied',
                                             redirect_uri=decoded_state.get('redirect_uri', None),
                                             shebang=decoded_state.get('shebang', False))

                    _auth._get_melwin_id(person_id)

                    token = _auth.generate_access_token(state=decoded_state.get('state', None), token_type='code')

                    # User successfully authenticated, add new entries
                    new_entries = {
                        _auth.client.get('response_type', 'access_token'): token,
                        'token_type': 'JWT',
                        'expires_in': JWT_INTITAL,
                        'scope': _auth.client.get('scope', 'read'),
                        'id_token': authorization.get('id_token', None),  # @TODO add to jwt as upstream_id_token claim
                    }
                    if client_state is not None:
                        new_entries['state'] = client_state
                    return redirect(process_redirect_uri(decoded_state.get('redirect_uri', None), new_entries, decoded_state.get('shebang', False)), code=302)
        else:
            return process_error('access_denied',
                                 redirect_uri=decoded_state.get('redirect_uri', None),
                                 shebang=decoded_state.get('shebang', False))
    except Exception as e:
        app.logger.exception('Could not authenticate, state is: {}'.format(state))

    return process_error('server_error')


@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def catch_all(path):
    return render_template('error.html',
                           client_name='Unknown',
                           client_id='Unknown',
                           redirect_uri='Unknown',
                           page_error='Invalid Request',
                           error_msg=ERR['invalid_request']['descr'])


@app.after_request
def after_request(response):
    response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate, public, max-age=0'
    response.headers['Expires'] = 0
    response.headers['Pragma'] = 'no-cache'
    return response


@app.route('/signin', methods=['GET', 'DELETE', 'PATCH', 'PUT', 'HEAD'])
def wrong_method():
    return process_error('unsupported_response_type')


@app.route('/revoke', methods=['POST'])
def revoke():
    token_hint = request.form.get('token_type_hint', None)
    token = request.form.get('token', None)
    client_id = request.form.get('client_id', None)
    client_secret = request.form.get('client_secret', None)

    _auth = Auth(client_id)
    if token is not None:
        if _auth.verify_token(token, token_type=token_hint, verify_jti=True, audience=client_id if token_hint == "id_token" else None) is True:
            if _auth.verify_client_secret(client_secret) is True:
                return '', 200

    return json.dumps({
        'error': 'access_denied'
    }), 401


@app.route('/verify', methods=['POST'])
def verify():
    token_hint = request.form.get('token_type_hint', None)
    token = request.form.get('access_token', None)
    client_id = request.form.get('client_id', None)
    client_secret = request.form.get('client_secret', None)

    _auth = Auth(client_id)

    if _auth.verify_client_secret(client_secret) is True:

        if token is not None:
            if _auth.verify_token(token, token_type=token_hint, verify_jti=False) is True:
                return json.dumps({
                    token_hint: token
                }), 200

    return json.dumps({
        'error': 'access_denied'
    }), 401


@app.route('/introspection', methods=['POST'])
def introspection():
    """
    The protected resource calls the introspection endpoint using an HTTP
    POST [RFC7231] request with parameters sent as
    "application/x-www-form-urlencoded
    :return:
    """
    token_hint = request.form.get('token_type_hint', 'access_token')
    token = request.form.get('access_token', None)
    client_id = request.form.get('client_id', None)
    client_secret = request.form.get('client_secret', None)

    if client_id is not None:

        try:
            _auth = Auth(client_id)

            if token is not None and _auth.verify_client_secret(client_secret):
                if _auth.verify_token(token, token_type=token_hint, verify_jti=False) is True:
                    _auth.decoded_token['active'] = True
                    return jsonify(_auth.decoded_token), 200

            return json.dumps({
                'error': 'access_denied'
            }), 401
        except Exception as e:
            app.logger.exception('Could not introspect token')
    return json.dumps({
        'error': 'unsupported_response_type'
    }), 401


##### Legacy token endpoint and user info endpoint for compatibility with older clients #####
@app.route('/confluence/token', methods=['POST'])
def confluence_token():
    try:
        token = request.form.get('code', None)
        client_id = request.form.get('client_id', None)
        redirect_uri = request.form.get('redirect_uri', None)
        grant_type = request.form.get('grant_type', None)
        client_secret = request.form.get('client_secret', None)
        scope = request.form.get('scope', 'read')

        if None in [client_id, redirect_uri, token, client_secret]:
            return process_error('invalid_request', redirect_uri=redirect_uri)

        if grant_type == 'authorization_code':

            _auth = Auth(client_id)

            if _auth._get_client() is None or len(_auth._get_client()) == 0 or client_id not in LEGACY_CLIENTS_ALLOWED:
                return process_error('invalid_request')

            if not _auth.verify_redirect_uri(redirect_uri):
                return process_error('invalid_request')

            if scope is None or _auth.verify_scope(scope) is False:
                return process_error('invalid_scope', redirect_uri=redirect_uri)

            if token is not None and _auth.verify_client_secret(client_secret) is True:
                if _auth.verify_token(token, token_type='code') is True:
                    _auth.person_id = _auth.decoded_token.get('person_id')
                    _auth.client_id = _auth.decoded_token.get('client_id')
                    _auth.melwin_id = _auth.decoded_token.get('melwin_id', 0)

                    access_token = _auth.generate_access_token(expiry=JWT_LIFE_SPAN, token_type='access_token')
                    refresh_token = _auth.generate_refresh_token(expiry=JWT_LIFE_SPAN)
                    id_token = _auth.generate_id_token(expiry=JWT_LIFE_SPAN)
                    state = _auth.decoded_token.get('state', None)

                    new_entries = {
                        "access_token": access_token,
                        "token_type": "Bearer",
                        "expires_in": JWT_LIFE_SPAN,  # _auth.decoded_token.get('exp'),
                        "refresh_token": refresh_token,
                        "id_token": id_token,
                        "scope": _auth.client.get('scope', 'read'),
                        "person_id": _auth.decoded_token.get('person_id'),
                    }

                    if state is not None:
                        new_entries['state'] = state

                    return jsonify(new_entries), 200

            return json.dumps({
                'error': 'access_denied'
            }), 401
    except Exception as e:
        app.logger.exception("")
    return json.dumps({
        'error': 'unsupported_response_type'
    }), 401


@app.route('/confluence/user', methods=['GET'])
def confluence_user():
    try:
        auth_header = request.headers.get('Authorization', '')
        if not auth_header:
            return jsonify({"error": "invalid_request", "error_description": "Authorization header missing"}), 401

        parts = auth_header.split()
        if len(parts) != 2 or parts[0].lower() != 'bearer':
            return jsonify({"error": "invalid_request", "error_description": "Invalid Authorization header format"}), 401

        token = parts[1]

        # Verify client_id and the token
        client_id = _get_client_id_from_token(token)
        if not client_id:
            return jsonify({"error": "invalid_token"}), 401
        _auth = Auth(client_id)

        if _auth._get_client() is None or len(_auth._get_client()) == 0 or client_id not in LEGACY_CLIENTS_ALLOWED:
            return process_error('invalid_request')

        # Legacy support for at when it should be id token.
        if not _auth.verify_token(token, token_type='access_token', audience=None):
            return jsonify({"error": "invalid_token"}), 401

        claims = _auth.decoded_token  # set by verify_token()

        # Make response from whitelist
        userinfo = {k: claims[k] for k in OIDC_USERINFO_CLAIMS if k in claims}

        person_id = userinfo.get('person_id', 0)

        if person_id is not False and person_id > 0:
            _status, first_name, last_name, email = get_lungo_person(person_id)
            return json.dumps({
                'person_id': person_id,
                'email': email,
                'name': first_name.strip() + ' ' + last_name.strip()
            }), 200

    except Exception as e:
        app.logger.exception('Could not get Confluence User')

    return json.dumps({
        'error': 'access_denied'
    }), 401


@app.route('/token', methods=['POST'])
def token():
    try:
        client_id = request.form.get('client_id', None)
        grant_type = request.form.get('grant_type', None)
        client_secret = request.form.get('client_secret', None)

        if None in [grant_type, client_id, client_secret]:
            return process_error('invalid_request')

        if grant_type == 'authorization_code' or grant_type == 'refresh_token':

            _auth = Auth(client_id)

            if _auth._get_client() is None or len(_auth._get_client()) == 0:
                return process_error('invalid_request')

            if grant_type == 'authorization_code':
                redirect_uri = request.form.get('redirect_uri', None)
                scope = request.form.get('scope', 'read')

                if not _auth.verify_redirect_uri(redirect_uri):
                    return process_error('invalid_request')

                if scope is None or _auth.verify_scope(scope) is False:
                    return process_error('invalid_scope', redirect_uri=redirect_uri)
                token = request.form.get('code', None)

            elif grant_type == 'refresh_token':
                token = request.form.get('refresh_token')

            if token is not None and _auth.verify_client_secret(client_secret) is True:
                if _auth.verify_token(token, token_type='code' if grant_type == 'authorization_code' else 'refresh_token') is True:
                    _auth.person_id = _auth.decoded_token.get('person_id')
                    _auth.client_id = _auth.decoded_token.get('client_id')
                    _auth.melwin_id = _auth.decoded_token.get('melwin_id', 0)

                    access_token = _auth.generate_access_token(expiry=JWT_INTITAL, token_type='access_token')
                    refresh_token = _auth.generate_refresh_token(expiry=JWT_LIFE_SPAN)
                    id_token = _auth.generate_id_token(expiry=JWT_LIFE_SPAN)
                    state = _auth.decoded_token.get('state', None)

                    new_entries = {
                        "access_token": access_token,
                        "token_type": "Bearer",
                        "expires_in": JWT_LIFE_SPAN,  # _auth.decoded_token.get('exp'),
                        "refresh_token": refresh_token,
                        "id_token": id_token,
                        "scope": "read",
                        "person_id": _auth.decoded_token.get('person_id'),
                        "melwin_id": _auth.decoded_token.get('melwin_id', None)
                    }

                    if grant_type == 'authorization_code':
                        new_entries['scope'] = scope

                    if state is not None:
                        new_entries['state'] = state

                    return jsonify(new_entries), 200

            return json.dumps({
                'error': 'access_denied'
            }), 401

        else:
            return json.dumps({
                'error': 'unsupported_grant_type'
            }), 400

    except Exception as e:
        app.logger.exception("Error while generating access_token")

    return json.dumps({
        'error': 'unsupported_response_type'
    }), 401


@app.route('/logout', methods=['GET'])
def logout():
    client_id = request.args.get('client_id', None)
    id_token = request.args.get('id_token_hint', None)
    # Support legacy key
    redirect_uri = request.args.get('redirect_uri', None)
    redirect_url = request.args.get('redirect_url', None)

    if client_id is not None:
        _auth = Auth(client_id)

        if redirect_url is not None and _auth.verify_redirect_uri(redirect_url):
            redirect_uri = redirect_url
        elif redirect_uri is not None and _auth.verify_redirect_uri(redirect_uri) is True:
            redirect_uri = redirect_uri
        else:
            return jsonify({"error": "invalid_request"}), 401

        if _auth.verify_token(id_token, token_type='id_token', verify_jti=False, audience=client_id) is False:

            if _verify_client_id(client_id) is False and _auth.verify_redirect_uri(redirect_uri) is False:
                return jsonify({"error": "invalid_request"}), 401

        _state = generate_state({'client_id': client_id, 'redirect_url': redirect_uri})
        params = {
            'post_logout_redirect_uri': '{}/logged/out/{}'.format(SERVER_BASE_URL, _state),
            'id_token_hint': id_token
        }
        return redirect(process_redirect_uri(OIDC_LOGOUT_URL, params), code=302)

    return process_error('server_error')


@app.route('/logged/out/<string:_state>', methods=['GET'])
def logged_out(_state):
    args = decode_state(state=_state)
    client_id = args.get('client_id', None)
    return_uri = args.get('redirect_url', '')

    if client_id is not None:
        _auth = Auth(client_id)
        if _auth.verify_redirect_uri(return_uri) is True:
            return redirect(return_uri, code=302)

    return process_error('server_error')


@app.route('/user', methods=['POST', 'GET'])
@app.route('/userinfo', methods=['POST', 'GET'])
def userinfo():
    auth_header = request.headers.get('Authorization', '')
    if not auth_header:
        return jsonify({"error": "invalid_request", "error_description": "Authorization header missing"}), 401

    parts = auth_header.split()
    if len(parts) != 2 or parts[0].lower() != 'bearer':
        return jsonify({"error": "invalid_request", "error_description": "Invalid Authorization header format"}), 401

    token = parts[1]

    # Verify client_id and the token
    client_id = _get_client_id_from_token(token)
    _auth = Auth(client_id)
    if _auth.verify_token(token, token_type='id_token', verify_jti=False, audience=client_id) is False:
        return jsonify({"error": "invalid_token"}), 401

    claims = _auth.decoded_token

    # Make response from whitelist
    userinfo = {k: claims[k] for k in OIDC_USERINFO_CLAIMS if k in claims}

    # Add avatar
    userinfo['picture'] = f"{SERVER_BASE_URL}/avatar"

    # OIDC requires "sub"
    if "sub" not in userinfo and "person_id" in userinfo:
        userinfo["sub"] = str(userinfo["person_id"])

    if "sub" not in userinfo:
        return jsonify({"error": "server_error", "error_description": "sub claim missing"}), 500

    return jsonify(userinfo), 200


@app.route('/avatar')
def get_avatar():
    auth_header = request.headers.get('Authorization', '')
    if not auth_header:
        return jsonify({"error": "invalid_request", "error_description": "Authorization header missing"}), 401

    parts = auth_header.split()
    if len(parts) != 2 or parts[0].lower() != 'bearer':
        return jsonify({"error": "invalid_request", "error_description": "Invalid Authorization header format"}), 401

    token = parts[1]
    # Verify client_id and the token
    client_id = _get_client_id_from_token(token)
    _auth = Auth(client_id)
    if _auth.verify_token(token, token_type='id_token', verify_jti=False, audience=client_id) is False:
        return jsonify({"error": "invalid_token"}), 401

    claims = _auth.decoded_token

    userinfo = {k: claims[k] for k in OIDC_USERINFO_CLAIMS if k in claims}

    status, avatar = get_lungo_avatar(userinfo.get('person_id', None))
    if status is False or avatar is None:
        abort(404, description="Avatar not found")

    try:
        if "," in avatar:
            base64_data = avatar.split(",")[1]
        else:
            base64_data = avatar

        # 3. Decode the base64 string into raw binary bytes
        image_bytes = base64.b64decode(base64_data)

        # 4. Convert bytes into a file-like object and stream it as a PNG
        return send_file(
            BytesIO(image_bytes),
            mimetype='image/png',
            as_attachment=False
        )

    except Exception as e:
        abort(500, description="Failed to process image data")


@app.route('/error', methods=['GET'])
def error():
    client_id = request.args.get('client_id')
    redirect_uri = request.args.get('redirect_uri')
    error = request.args.get('error')
    page_error = None

    _auth = Auth(client_id)

    if None in [client_id, redirect_uri]:
        page_error = "invalid_request"

    if not _auth.verify_redirect_uri(redirect_uri):
        page_error = "invalid_client"

    return render_template('error.html',
                           client_name=_auth.client.get('name', 'Ukjent'),
                           client_id=client_id,
                           redirect_uri=redirect_uri,
                           page_error=page_error,
                           error_msg=error)


@app.route('/help', methods=['GET'])
def help():
    # Issues authorization code
    client_id = request.args.get('client_id', None)
    redirect_uri = request.args.get('redirect_uri', None)
    response_type = request.args.get('response_type', None)
    scope = request.args.get('scope', None)
    shebang = request.args.get('shebang', 0)

    _auth = Auth(client_id)

    if _auth._get_client() is None or len(_auth._get_client()) == 0:
        return process_error('invalid_request')

    # First verify redirect_uri
    if not _auth.verify_redirect_uri(redirect_uri):
        return process_error('invalid_request')

    if scope is None or _auth.verify_scope(scope) is False:
        return process_error('invalid_scope', redirect_uri=redirect_uri, shebang=shebang)

    if not _auth.verify_response_type(response_type):
        return process_error('invalid_request', redirect_uri=redirect_uri, shebang=shebang)

    return render_template('help.html',
                           client_name=_auth.client.get('name', 'Unknown'),
                           client_scope=scope,
                           client_id=client_id,
                           redirect_uri=redirect_uri,
                           response_type=response_type,
                           shebang=shebang)


if __name__ == '__main__':
    # context = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
    # context.load_cert_chain('domain.crt', 'domain.key')
    # app.run(port = 5000, debug = True, ssl_context = context)
    app.run(port=SERVER_PORT, debug=SERVER_DEBUG)
