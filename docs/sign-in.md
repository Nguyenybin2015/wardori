# Sign-in and access

People can sign in with a password or through your identity provider (OpenID Connect). What they see is decided by
roles per project and environment.

## Single sign-on

You need `WARDORI_SECRET_KEY` in `.env` ([self-hosting](self-hosting.md#quick-start) creates it) and a `WARDORI_PUBLIC_URL` that matches the
address people open.

1. Open **Settings > Single sign-on** and copy the **Redirect URL**. Register exactly this address, without
   wildcards.
2. Create a confidential OIDC web application at your identity provider and note its client ID and secret.
3. Enter the issuer:

   | Provider | Issuer | Groups |
   |---|---|---|
   | Google Workspace | `https://accounts.google.com` | Google sends no groups: assign people in Wardori. **Allowed email domains** is required. |
   | Microsoft Entra ID | `https://login.microsoftonline.com/TENANT_ID/v2.0` | Add a groups claim with "Groups assigned to the application". It holds group IDs. |
   | Okta | `https://YOUR-ORG.okta.com` | Add a groups claim to the application |
   | Keycloak | `https://keycloak.example.com/realms/REALM` | Add a "Group Membership" mapper and turn "Full group path" off |

4. Leave **Role of new users** at `none`, save, and try to sign in from a private window.
5. Turn on **Require single sign-on** only after that works. Administrators with a password can still sign in, in case the
   provider fails; keep at least one such account.

For Keycloak on a private network, set `WARDORI_ALLOW_PRIVATE_SSO=1` in `.env` and run `docker compose up -d`.

Only Keycloak has been tested end to end. Reports about the other providers are welcome.

## Access by project and environment

1. **Settings > Environments**: development, staging and production exist already.
2. **Settings > Groups**: create groups. To match an SSO group, enter its name (its ID for Entra).
3. **Settings > Access > Add a grant**: choose a group, role, project and environment.

| Who | Role | Project | Environment |
|---|---|---|---|
| Backend | member | `acme/shop*` | development |
| Backend | viewer | `acme/shop*` | production |
| Security | member | all | all |

Give people the organisation role `none`; any other role applies to every project. **Settings > Users > View access** shows
what a person can really do. Every rule in detail: [access.md](access.md).
