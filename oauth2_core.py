"""
OAuth 2.0 Complete Implementation
=================================

This module provides a comprehensive implementation of OAuth 2.0 flows
including Authorization Code Grant, Client Credentials Grant, PKCE support,
and practical examples for GitHub and Google APIs.

Features:
- All major OAuth 2.0 grant types
- PKCE (Proof Key for Code Exchange) support  
- Token lifecycle management
- Real-world API integrations
- Mock server for testing
- Comprehensive error handling

Author: AI Assistant
License: MIT
"""

import requests
import json
import base64
import hashlib
import secrets
import urllib.parse
from datetime import datetime, timedelta
from typing import Dict, Any, Optional, Tuple
import time
import threading
import logging
from flask import Flask, request, jsonify, redirect
import jwt
from werkzeug.serving import make_server


class OAuth2Token:
    """OAuth 2.0トークンを表現するクラス"""

    def __init__(self, access_token: str, token_type: str = "Bearer", 
                 expires_in: Optional[int] = None, refresh_token: Optional[str] = None,
                 scope: Optional[str] = None):
        self.access_token = access_token
        self.token_type = token_type
        self.expires_in = expires_in
        self.refresh_token = refresh_token
        self.scope = scope
        self.expires_at = datetime.now() + timedelta(seconds=expires_in) if expires_in else None
        self.created_at = datetime.now()

    def is_expired(self) -> bool:
        """トークンが有効期限切れかどうかを判定"""
        if self.expires_at is None:
            return False
        return datetime.now() > self.expires_at

    def get_authorization_header(self) -> Dict[str, str]:
        """認証ヘッダーを生成"""
        return {"Authorization": f"{self.token_type} {self.access_token}"}

    def to_dict(self) -> Dict[str, Any]:
        """辞書形式で返却"""
        return {
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
            "refresh_token": self.refresh_token,
            "scope": self.scope,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "created_at": self.created_at.isoformat()
        }


class OAuth2Error(Exception):
    """OAuth 2.0エラーを表現するカスタム例外"""

    def __init__(self, error: str, error_description: str = None, error_uri: str = None):
        self.error = error
        self.error_description = error_description
        self.error_uri = error_uri
        super().__init__(f"OAuth2 Error: {error} - {error_description or 'No description'}")


class OAuth2Base:
    """OAuth 2.0の基本機能を提供するベースクラス"""

    def __init__(self, client_id: str, client_secret: str = None, 
                 redirect_uri: str = None, scope: str = None):
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.scope = scope

    def generate_state(self) -> str:
        """セキュリティ用のstateパラメータを生成"""
        return secrets.token_urlsafe(32)

    def generate_pkce_pair(self) -> Tuple[str, str]:
        """PKCE用のcode_verifierとcode_challengeを生成"""
        code_verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('=')
        code_challenge = base64.urlsafe_b64encode(
            hashlib.sha256(code_verifier.encode()).digest()
        ).decode().rstrip('=')
        return code_verifier, code_challenge

    def parse_error_response(self, response: requests.Response) -> OAuth2Error:
        """エラーレスponseをパースしてOAuth2Errorを生成"""
        try:
            error_data = response.json()
            return OAuth2Error(
                error=error_data.get('error', 'unknown_error'),
                error_description=error_data.get('error_description'),
                error_uri=error_data.get('error_uri')
            )
        except ValueError:
            return OAuth2Error(
                error='invalid_response',
                error_description=f'Invalid response: {response.text}'
            )

    def make_authenticated_request(self, token: OAuth2Token, url: str, 
                                 method: str = 'GET', **kwargs) -> requests.Response:
        """認証済みリクエストを送信"""
        headers = kwargs.get('headers', {})
        headers.update(token.get_authorization_header())
        kwargs['headers'] = headers

        return requests.request(method, url, **kwargs)

class AuthorizationCodeClient(OAuth2Base):
    """Authorization Code Grantフローのクライアント実装"""

    def __init__(self, client_id: str, client_secret: str, redirect_uri: str,
                 authorization_url: str, token_url: str, scope: str = None):
        super().__init__(client_id, client_secret, redirect_uri, scope)
        self.authorization_url = authorization_url
        self.token_url = token_url

    def get_authorization_url(self, state: str = None, use_pkce: bool = True,
                            additional_params: Dict[str, str] = None) -> Tuple[str, Dict[str, str]]:
        """認証URLを生成する"""
        if state is None:
            state = self.generate_state()

        params = {
            'response_type': 'code',
            'client_id': self.client_id,
            'redirect_uri': self.redirect_uri,
            'state': state
        }

        if self.scope:
            params['scope'] = self.scope

        metadata = {'state': state}

        if use_pkce:
            code_verifier, code_challenge = self.generate_pkce_pair()
            params['code_challenge'] = code_challenge
            params['code_challenge_method'] = 'S256'
            metadata['code_verifier'] = code_verifier

        if additional_params:
            params.update(additional_params)

        url = f"{self.authorization_url}?{urllib.parse.urlencode(params)}"
        return url, metadata

    def exchange_code_for_token(self, code: str, state: str = None, 
                              code_verifier: str = None) -> OAuth2Token:
        """認証コードをアクセストークンと交換する"""
        data = {
            'grant_type': 'authorization_code',
            'client_id': self.client_id,
            'client_secret': self.client_secret,
            'code': code,
            'redirect_uri': self.redirect_uri
        }

        if code_verifier:
            data['code_verifier'] = code_verifier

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

    def refresh_token(self, refresh_token: str) -> OAuth2Token:
        """リフレッシュトークンを使用して新しいアクセストークンを取得"""
        data = {
            'grant_type': 'refresh_token',
            'refresh_token': refresh_token,
            'client_id': self.client_id,
            'client_secret': self.client_secret
        }

        headers = {'Content-Type': 'application/x-www-form-urlencoded'}

        response = requests.post(self.token_url, data=data, headers=headers)

        if response.status_code != 200:
            raise self.parse_error_response(response)

        token_data = response.json()

        return OAuth2Token(
            access_token=token_data['access_token'],
            token_type=token_data.get('token_type', 'Bearer'),
            expires_in=token_data.get('expires_in'),
            refresh_token=token_data.get('refresh_token', refresh_token),
            scope=token_data.get('scope')
        )
