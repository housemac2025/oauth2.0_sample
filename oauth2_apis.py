
class GitHubOAuth2Client(AuthorizationCodeClient):
    """GitHub OAuth 2.0 APIクライアント"""

    def __init__(self, client_id: str, client_secret: str, redirect_uri: str = "http://localhost:8080/callback"):
        super().__init__(
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            authorization_url="https://github.com/login/oauth/authorize",
            token_url="https://github.com/login/oauth/access_token",
            scope="user repo"
        )

    def get_user_info(self, token: OAuth2Token) -> Dict[str, Any]:
        """認証されたユーザーの情報を取得"""
        response = self.make_authenticated_request(
            token, "https://api.github.com/user"
        )
        response.raise_for_status()
        return response.json()

    def get_user_repos(self, token: OAuth2Token, per_page: int = 30) -> Dict[str, Any]:
        """ユーザーのリポジトリ一覧を取得"""
        response = self.make_authenticated_request(
            token, 
            f"https://api.github.com/user/repos?per_page={per_page}"
        )
        response.raise_for_status()
        return response.json()


class GoogleOAuth2Client(AuthorizationCodeClient):
    """Google OAuth 2.0 APIクライアント"""

    def __init__(self, client_id: str, client_secret: str, 
                 redirect_uri: str = "http://localhost:8080/callback",
                 scopes: list = None):
        if scopes is None:
            scopes = [
                "https://www.googleapis.com/auth/userinfo.email",
                "https://www.googleapis.com/auth/userinfo.profile"
            ]

        super().__init__(
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            authorization_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
            scope=" ".join(scopes)
        )

    def get_authorization_url_with_google_params(self, state: str = None, 
                                               force_consent: bool = False) -> Tuple[str, Dict[str, str]]:
        """Google特有のパラメータを含む認証URLを生成"""
        additional_params = {
            "access_type": "offline",
            "include_granted_scopes": "true"
        }

        if force_consent:
            additional_params["prompt"] = "consent"

        return self.get_authorization_url(state=state, additional_params=additional_params)

    def get_user_info(self, token: OAuth2Token) -> Dict[str, Any]:
        """Google ユーザー情報を取得"""
        response = self.make_authenticated_request(
            token, "https://www.googleapis.com/oauth2/v2/userinfo"
        )
        response.raise_for_status()
        return response.json()
