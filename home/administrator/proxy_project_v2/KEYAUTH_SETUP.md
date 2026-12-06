# KeyAuth Web Activation

The web service validates license keys with KeyAuth and adds the requesting IP to the proxy allowlist. Telegram is no longer started by `scripts/start_all.bat`; the old bot source is left in place but is not part of this flow.

## Configuration

`m3sb.env` must be beside the `scripts` directory. Set `KEYAUTH_APP_NAME`, `KEYAUTH_OWNER_ID`, `KEYAUTH_APP_SECRET`, and `KEYAUTH_APP_VERSION` there. Keep this file private and do not commit or share it. The web service reads it at startup; environment variables already set by the process take precedence.

On Windows, deploy the project under `C:\m3sb` as the existing batch files expect, then run `scripts\start_keyauth.bat` or `scripts\start_all.bat`. The activation page listens on port `8443`.

## HTTPS and Proxy IP

The built-in server uses plain HTTP. Do not expose port `8443` directly to the public internet. Put it behind a TLS-enabled reverse proxy and publish the page over HTTPS. If that proxy forwards the visitor IP, configure it to overwrite `X-Forwarded-For` and set `M3SB_TRUST_PROXY=true`; otherwise leave the setting as `false`. Never trust forwarded headers from arbitrary clients.

## Key Rotation

The KeyAuth secret was shared in the setup conversation. Rotate it in the KeyAuth dashboard, then update the private `m3sb.env` file before deploying. Do not put the replacement secret in a batch file, source code, or a public repository.

## Validation

The activation path requires an actual KeyAuth license to test end-to-end. A successful app initialization confirms the application credentials, but does not validate any particular license key.
