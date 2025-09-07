#!/usr/bin/env python3
"""
OAuth 2.0 使用例
================

このファイルには実際の使用例が含まれています。
"""

from oauth2_core import *
from oauth2_grants import *
from oauth2_apis import *


def github_example():
    """GitHub OAuth 2.0の使用例"""
    print("GitHub OAuth 2.0 Example")
    print("=" * 40)

    # 設定（実際の値に置き換えてください）
    CLIENT_ID = "your_github_client_id"
    CLIENT_SECRET = "your_github_client_secret"

    # GitHub クライアントを作成
    github = GitHubOAuth2Client(CLIENT_ID, CLIENT_SECRET)

    # ステップ1: 認証URLを生成
    auth_url, metadata = github.get_authorization_url()
    print(f"認証URL: {auth_url}")
    print(f"State: {metadata['state']}")

    # ステップ2: ユーザーが認証後、コードを取得（実際のアプリではコールバックで受信）
    # authorization_code = "received_from_callback"

    # ステップ3: コードをトークンに交換
    # token = github.exchange_code_for_token(
    #     code=authorization_code,
    #     code_verifier=metadata.get('code_verifier')
    # )

    # ステップ4: APIを呼び出し
    # user_info = github.get_user_info(token)
    # repos = github.get_user_repos(token)

    print("認証URLにアクセスして認証を完了してください")


def pkce_example():
    """PKCE使用例"""
    print("\nPKCE Example")
    print("=" * 40)

    # PKCE対応クライアント（client_secretなしでも動作）
    pkce_client = PKCEAuthorizationCodeClient(
        client_id="your_client_id",
        redirect_uri="http://localhost:8080/callback",
        authorization_url="https://example.com/oauth/authorize",
        token_url="https://example.com/oauth/token"
    )

    # PKCEフローを開始
    pkce_info = pkce_client.start_pkce_flow()

    print(f"認証URL: {pkce_info['authorization_url']}")
    print(f"Code Verifier: {pkce_info['code_verifier']}")
    print(f"Code Challenge: {pkce_info['code_challenge']}")

    # 認証完了後
    # token = pkce_client.complete_pkce_flow(
    #     code="authorization_code",
    #     code_verifier=pkce_info['code_verifier']
    # )


def client_credentials_example():
    """Client Credentials Grant使用例"""
    print("\nClient Credentials Example")
    print("=" * 40)

    # サーバー間通信用
    client = ClientCredentialsClient(
        client_id="your_client_id",
        client_secret="your_client_secret",
        token_url="https://api.example.com/oauth/token"
    )

    try:
        # トークンを取得
        token = client.get_access_token()
        print(f"Access Token: {token.access_token[:20]}...")

        # APIを呼び出し
        response = client.make_authenticated_request(
            token, 
            "https://api.example.com/data"
        )
        print(f"API Response Status: {response.status_code}")

    except OAuth2Error as e:
        print(f"OAuth Error: {e.error} - {e.error_description}")


def token_management_example():
    """トークン管理の使用例"""
    print("\nToken Management Example")
    print("=" * 40)

    # 任意のクライアント
    client = ClientCredentialsClient("client_id", "client_secret", "token_url")

    # トークンマネージャーを作成
    token_manager = OAuth2TokenManager(client)

    # 仮のトークンを作成
    mock_token = OAuth2Token(
        access_token="example_token",
        expires_in=3600,
        refresh_token="example_refresh_token"
    )

    # トークンを保存
    token_manager.store_token(mock_token, "api_access")

    # 有効なトークンを取得（期限切れなら自動更新を試行）
    valid_token = token_manager.get_valid_token("api_access")

    if valid_token:
        print("有効なトークンを取得しました")
    else:
        print("有効なトークンがありません")

    # トークン情報を表示
    info = token_manager.get_token_info()
    print(f"トークン情報: {info}")


if __name__ == "__main__":
    github_example()
    pkce_example()
    client_credentials_example()
    token_management_example()
