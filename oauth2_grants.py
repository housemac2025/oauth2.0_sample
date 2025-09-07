
class ClientCredentialsClient(OAuth2Base):
    """Client Credentials Grantフローのクライアント実装"""

    def __init__(self, client_id: str, client_secret: str, token_url: str, scope: str = None):
        super().__init__(client_id, client_secret, scope=scope)
        self.token_url = token_url

    def get_access_token(self, additional_params: Dict[str, str] = None) -> OAuth2Token:
        """Client Credentialsフローでアクセストークンを取得"""
        data = {
            'grant_type': 'client_credentials',
            'client_id': self.client_id,
            'client_secret': self.client_secret
        }

        if self.scope:
            data['scope'] = self.scope

        if additional_params:
            data.update(additional_params)

        headers = {'Content-Type': 'application/x-www-form-urlencoded'}

        response = requests.post(self.token_url, data=data, headers=headers)

        if response.status_code != 200:
            raise self.parse_error_response(response)

        token_data = response.json()

        return OAuth2Token(
            access_token=token_data['access_token'],
            token_type=token_data.get('token_type', 'Bearer'),
            expires_in=token_data.get('expires_in'),
            scope=token_data.get('scope')
        )


class PKCEAuthorizationCodeClient(AuthorizationCodeClient):
    """PKCE対応のAuthorization Code Grantクライアント"""

    def __init__(self, client_id: str, redirect_uri: str, authorization_url: str, 
                 token_url: str, scope: str = None, client_secret: str = None):
        super().__init__(client_id, client_secret, redirect_uri, authorization_url, token_url, scope)

    def start_pkce_flow(self, state: str = None, additional_params: Dict[str, str] = None) -> Dict[str, str]:
        """PKCE フローを開始し、必要な情報を返す"""
        if state is None:
            state = self.generate_state()

        code_verifier, code_challenge = self.generate_pkce_pair()

        params = {
            'response_type': 'code',
            'client_id': self.client_id,
            'redirect_uri': self.redirect_uri,
            'code_challenge': code_challenge,
            'code_challenge_method': 'S256',
            'state': state
        }

        if self.scope:
            params['scope'] = self.scope

        if additional_params:
            params.update(additional_params)

        authorization_url = f"{self.authorization_url}?{urllib.parse.urlencode(params)}"

        return {
            'authorization_url': authorization_url,
            'state': state,
            'code_verifier': code_verifier,
            'code_challenge': code_challenge
        }

    def complete_pkce_flow(self, code: str, code_verifier: str, 
                          state: str = None) -> OAuth2Token:
        """PKCE フローを完了してトークンを取得"""
        data = {
            'grant_type': 'authorization_code',
            'client_id': self.client_id,
            'code': code,
            'redirect_uri': self.redirect_uri,
            'code_verifier': code_verifier
        }

        if self.client_secret:
            data['client_secret'] = self.client_secret

        headers = {'Content-Type': 'application/x-www-form-urlencoded'}

        response = requests.post(self.token_url, data=data, headers=headers)

        if response.status_code != 200:
            raise self.parse_error_response(response)

        token_data = response.json()

        return OAuth2Token(
            access_token=token_data['access_token'],
            token_type=token_data.get('token_type', 'Bearer'),
            expires_in=token_data.get('expires_in'),
            refresh_token=token_data.get('refresh_token'),
            scope=token_data.get('scope')
        )


class OAuth2TokenManager:
    """OAuth 2.0トークンの管理とライフサイクル管理"""

    def __init__(self, client):
        self.client = client
        self.tokens = {}

    def get_valid_token(self, scope: str = None) -> Optional[OAuth2Token]:
        """有効なトークンを取得、期限切れの場合は自動更新を試行"""
        key = scope or 'default'
        token = self.tokens.get(key)

        if token is None:
            return None

        if not token.is_expired():
            return token

        if token.refresh_token and hasattr(self.client, 'refresh_token'):
            try:
                new_token = self.client.refresh_token(token.refresh_token)
                self.tokens[key] = new_token
                return new_token
            except Exception:
                del self.tokens[key]

        return None

    def store_token(self, token: OAuth2Token, scope: str = None):
        """トークンを保存"""
        key = scope or 'default'
        self.tokens[key] = token

    def get_token_info(self) -> Dict[str, Dict[str, Any]]:
        """保存されているトークンの情報を取得"""
        info = {}
        for scope, token in self.tokens.items():
            info[scope] = {
                'expired': token.is_expired(),
                'expires_at': token.expires_at.isoformat() if token.expires_at else None,
                'has_refresh_token': token.refresh_token is not None,
                'scope': token.scope
            }
        return info
