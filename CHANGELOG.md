# Changelog

## [0.6.0](https://github.com/workos/workos-android/compare/v0.5.0...v0.6.0) (2026-12-19)

* [#37](https://github.com/workos/workos-android/pull/37) feat(generated): regenerate from spec (1 change)

  **Features**
  * **[directory_sync](https://workos.com/docs/reference/directory-sync)**:
    * Added `authentik scim v2.0` to `DirectoryType`
  * **[multi_factor_auth](https://workos.com/docs/reference/authkit/mfa)**:
    * Added `last_verified_at` to MFA models
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Added `organization_id` to `OrganizationAuthorizedConnectApplicationListData`
    * Added enum `IssuerTrustsCreateRequestType`
    * Added `not_openai_issuer` to `ErrorBodyCode`
  * **[events](https://workos.com/docs/reference/events)**:
    * Added enum `IssuerTrustType`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added enum `ConnectedAccountStateReason`
    * Added enum `DataIntegrationsListResponseDataConnectedAccountStateReason`
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Added `KeycloakOIDC` to `ConnectionType`
    * Added `KeycloakOIDC` to `ProfileConnectionType`
    * Added `KeycloakOIDC` to `ConnectionsConnectionType`
    * Added `AuthentikOIDC` to `ConnectionType`
    * Added `AuthentikOIDC` to `ProfileConnectionType`
    * Added `AuthentikOIDC` to `ConnectionsConnectionType`
    * Added `AuthentikSAML` to `ConnectionType`
    * Added `AuthentikSAML` to `ProfileConnectionType`
    * Added `AuthentikSAML` to `ConnectionsConnectionType`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added `organization_id` to `AuthorizedConnectApplicationListData`
    * Added parameter `UserManagementUsersAuthorizedApplications.list.organization_id`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added `authentication_factor.created` to `CreateWebhookEndpointEvents`
    * Added `authentication_factor.deleted` to `CreateWebhookEndpointEvents`
    * Added `authentication_factor.verified` to `CreateWebhookEndpointEvents`
    * Added `authentication_factor.created` to `UpdateWebhookEndpointEvents`
    * Added `authentication_factor.deleted` to `UpdateWebhookEndpointEvents`
    * Added `authentication_factor.verified` to `UpdateWebhookEndpointEvents`

  **Fixes**
  * **[events](https://workos.com/docs/reference/events)**:
    * Updated model `EventSchema`
    * Changed the type of `IssuerTrust.type`
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Changed the type of `IssuerTrustsCreateRequest.type`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Changed the type of `ConnectedAccount.state_reason`
    * Changed the type of `DataIntegrationsListResponseDataConnectedAccount.state_reason`
    * Updated endpoint `GET /organizations/{organization_id}/connected_accounts/{slug}`
    * Updated endpoint `POST /organizations/{organization_id}/connected_accounts/{slug}`
    * Updated endpoint `PUT /organizations/{organization_id}/connected_accounts/{slug}`
    * Updated endpoint `DELETE /organizations/{organization_id}/connected_accounts/{slug}`
    * Updated endpoint `GET /organizations/{organization_id}/data_providers`
  * **[vault](https://workos.com/docs/reference/vault)**:
    * Updated the documentation of endpoint `POST /vault/v1/keys/data-key`
    * Updated the documentation of endpoint `POST /vault/v1/keys/decrypt`
    * Updated the documentation of endpoint `POST /vault/v1/keys/rekey`

## [0.5.0](https://github.com/workos/workos-android/compare/v0.4.2...v0.5.0) (2026-12-11)

### ⚠ BREAKING CHANGES

* Publish the core artifact as an AAR ([#33](https://github.com/workos/workos-android/issues/33))
* Use the standard library Instant, remove kotlinx-datetime ([#32](https://github.com/workos/workos-android/issues/32))
* ship the public-client surface only ([#28](https://github.com/workos/workos-android/issues/28))

### Features

* **authkit:** Add the Android AuthKit module with a Custom Tab launcher ([#25](https://github.com/workos/workos-android/issues/25)) ([9ef620b](https://github.com/workos/workos-android/commit/9ef620b93c5225349f02cf876dccf90e6845a7ef))
* Publish the core artifact as an AAR ([#33](https://github.com/workos/workos-android/issues/33)) ([9758d9e](https://github.com/workos/workos-android/commit/9758d9e7ad6b75202a16dd28f3e0829d517e5f55))
* **session:** Add a session manager for public clients ([#24](https://github.com/workos/workos-android/issues/24)) ([5512c88](https://github.com/workos/workos-android/commit/5512c88a703100a91f02de91ba6b40af2ca7b86f))
* ship the public-client surface only ([#28](https://github.com/workos/workos-android/issues/28)) ([d52b74e](https://github.com/workos/workos-android/commit/d52b74e3f2d83636512822fd7b20b4f02bc2ad70))
* **transport:** Accept an app-supplied OkHttpClient and request options on PublicClient ([#21](https://github.com/workos/workos-android/issues/21)) ([8d6e44e](https://github.com/workos/workos-android/commit/8d6e44ee17266a67f6a8f09e24e53b6bb13f17f1))


### Bug Fixes

* **authkit:** Keep the redirect placeholders in the AAR ([#34](https://github.com/workos/workos-android/issues/34)) ([e8d7e0a](https://github.com/workos/workos-android/commit/e8d7e0a537047ff7070c08d3bb85156b36ec7d96))
* **authkit:** Keep the session when the Keystore read fails ([#30](https://github.com/workos/workos-android/issues/30)) ([67a1a9c](https://github.com/workos/workos-android/commit/67a1a9c4e06c806dc5151200741857732ceb418d))
* **authkit:** Publish a javadoc jar for the AuthKit AAR ([#31](https://github.com/workos/workos-android/issues/31)) ([302e250](https://github.com/workos/workos-android/commit/302e250addb16707bbd3a813bebdb0ad125620d9))
* **transport:** Type network failures as not-sent or outcome-unknown ([#22](https://github.com/workos/workos-android/issues/22)) ([b94421e](https://github.com/workos/workos-android/commit/b94421e9a5144ad5a44877271e492cea351415af))
* Use the standard library Instant, remove kotlinx-datetime ([#32](https://github.com/workos/workos-android/issues/32)) ([8356758](https://github.com/workos/workos-android/commit/8356758bc3cd34d3d1fd8ed1a2440eab02e5697a))

* [#29](https://github.com/workos/workos-android/pull/29) fix(generated): regenerate from spec

  **Features**
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Added `deprecated_events` to `ErrorBodyCode`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added model `DeprecatedEventsErrorBody`

  **Fixes**
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Changed errors for endpoint `POST /webhook_endpoints`
    * Changed errors for endpoint `PATCH /webhook_endpoints/{id}`

## [0.4.2](https://github.com/workos/workos-android/compare/v0.4.1...v0.4.2) (2026-11-13)


### Bug Fixes

* **session:** Reject non-user access tokens in session cookies ([#16](https://github.com/workos/workos-android/issues/16)) ([3d888d9](https://github.com/workos/workos-android/commit/3d888d9db1a07b4eae6d8c2bae14487acf968174))

## [0.4.1](https://github.com/workos/workos-android/compare/v0.4.0...v0.4.1) (2026-10-29)


### Bug Fixes

* PublicClient sends no client_secret on code and refresh exchange ([#13](https://github.com/workos/workos-android/issues/13)) ([#14](https://github.com/workos/workos-android/issues/14)) ([bc767d1](https://github.com/workos/workos-android/commit/bc767d198b40033856f8a157dba42af44aed1cc8))

## [0.4.0](https://github.com/workos/workos-android/compare/v0.3.0...v0.4.0) (2026-09-17)


### Features

* Add optional issuers check to session authentication ([#9](https://github.com/workos/workos-android/issues/9)) ([fa57545](https://github.com/workos/workos-android/commit/fa57545a558e943e15d03c440dc6267f3ad044c0))

## [0.3.0](https://github.com/workos/workos-android/compare/v0.2.1...v0.3.0) (2026-08-17)


### Features

* **transport:** send a WorkOS Android/&lt;version&gt; User-Agent header ([#5](https://github.com/workos/workos-android/issues/5)) ([8588113](https://github.com/workos/workos-android/commit/858811386f48063503c7deaf837cfdd0ac35e11b))

## [0.2.1](https://github.com/workos/workos-android/compare/v0.2.0...v0.2.1) (2026-08-05)


### Bug Fixes

* **build:** promote kotlinx deps to api scope ([#3](https://github.com/workos/workos-android/issues/3)) ([5341736](https://github.com/workos/workos-android/commit/53417367483bb02d6f69547cfb049f0e7b2ccec0))

## [0.2.0](https://github.com/workos/workos-android/compare/v0.1.0...v0.2.0) (2026-08-05)


### Features

* AuthKit Actions (H03) and Vault client-side crypto (H18) ([c4960e2](https://github.com/workos/workos-android/commit/c4960e2eccc01f1e4b6fc82879a040a3d4522b22))
* hand-maintained helper layer, part 1 (Passwordless, H08, H10, H19) ([31771ea](https://github.com/workos/workos-android/commit/31771ea5fb3d17fe650ed77fc832361ade54976c))
* initial Android (Kotlin) SDK ([16d09dc](https://github.com/workos/workos-android/commit/16d09dca0700376f86374fa86a3cdc3f0579bb65))
* Iron Fe26.2 session sealing (H06), verified against a workos-node token ([b80c7a4](https://github.com/workos/workos-android/commit/b80c7a43e82b1636ee89fd8babb54057b6fb7574))
* publish API docs to GitHub Pages ([0f7756d](https://github.com/workos/workos-android/commit/0f7756d28c50e0d78dbf1953446196c04f42e02e))
* publish to Maven Central via split release workflow ([a1daa5e](https://github.com/workos/workos-android/commit/a1daa5ec77a4b1a4a7cfdb7a2488b3c20ba1cab9))
* webhook signature verification (H01, H02) ([6d2aa96](https://github.com/workos/workos-android/commit/6d2aa96bda67a07d39212996e1144555b05d59e9))
