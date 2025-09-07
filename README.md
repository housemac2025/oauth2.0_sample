# OAuth 2.0 Complete Implementation

この実装は、OAuth 2.0の主要なフローを包括的にサポートするPythonライブラリです。

## 特徴

- ✅ Authorization Code Grant (PKCE対応)
- ✅ Client Credentials Grant  
- ✅ Resource Owner Password Credentials Grant
- ✅ トークンライフサイクル管理
- ✅ GitHub・Google API統合例
- ✅ 包括的なエラーハンドリング
- ✅ テスト用モックサーバー

## インストール

必要な依存関係をインストール:

```bash
pip install requests flask cryptography PyJWT requests-oauthlib
```

## 基本的な使用方法

### 1. GitHub認証

```python
from oauth2_apis import GitHubOAuth2Client

# クライアント作成
github = GitHubOAuth2Client("your_client_id", "your_client_secret")

# 認証URL生成
auth_url, metadata = github.get_authorization_url()

# ユーザーをauth_urlにリダイレクト
# コールバック受信後:
token = github.exchange_code_for_token(code, code_verifier=metadata['code_verifier'])

# API使用
user_info = github.get_user_info(token)
```

### 2. PKCEを使用したセキュアな認証

```python
from oauth2_grants import PKCEAuthorizationCodeClient

pkce_client = PKCEAuthorizationCodeClient(
    client_id="your_client_id",
    redirect_uri="http://localhost:8080/callback",
    authorization_url="https://example.com/oauth/authorize",
    token_url="https://example.com/oauth/token"
)

# PKCEフロー開始
pkce_info = pkce_client.start_pkce_flow()

# 認証完了後
token = pkce_client.complete_pkce_flow(
    code="authorization_code",
    code_verifier=pkce_info['code_verifier']
)
```

### 3. サーバー間通信

```python
from oauth2_grants import ClientCredentialsClient

client = ClientCredentialsClient(
    client_id="your_client_id",
    client_secret="your_client_secret", 
    token_url="https://api.example.com/oauth/token"
)

token = client.get_access_token()
response = client.make_authenticated_request(token, "https://api.example.com/data")
```

## セキュリティ考慮事項

- ✅ PKCEを可能な限り使用
- ✅ StateパラメータでCSRF攻撃防止
- ✅ HTTPS必須
- ✅ 適切なトークン保存・管理
- ✅ 最小権限の原則

## ファイル構造

```
oauth2_complete/
├── oauth2_core.py      # 基本クラスとトークン管理
├── oauth2_grants.py    # 各種Grant実装
├── oauth2_apis.py      # GitHub・Google API統合
├── examples.py         # 使用例
└── README.md           # このファイル
```

## 参考資料

- RFC 6749: OAuth 2.0 Authorization Framework
- RFC 7636: PKCE (Proof Key for Code Exchange)
- RFC 8252: OAuth 2.0 for Native Apps

## ライセンス

MIT License - 自由にご利用ください。

## 注意事項

このコードはデモンストレーション用です。本番環境では以下を検討してください:

- 適切なログ・監査機能
- より詳細なエラーハンドリング
- セキュリティヘッダーの追加
- レート制限の実装
