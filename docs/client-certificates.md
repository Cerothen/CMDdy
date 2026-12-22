# Client Certificates

![Client Certificates](screenshots/client-certificates.png)

**Certificates & TLS > Client Certificates** (administrators only) lets hosts require a certificate from
CMDdy's own certificate authority (mutual TLS). Only browsers and devices you issued a certificate to can
reach those hosts; everyone else is refused during the TLS handshake or with 403.

The feature is **off by default**. While it is off, nothing of it reaches the Caddyfile and no CA files are
written; the CA, the certificates and the hosts' settings stay in the database for when it is turned on again.

## Requirements

Revocation is checked by the [caddy-revocation-validator](https://github.com/gr33nbl00d/caddy-revocation-validator)
plugin. Add **Client certificate revocation** in the [Build Center](build-center.md) and switch to the new build
before turning the feature on. If the running Caddy loses the plugin later, every host that requires client
certificates refuses all requests (it never opens up), and the Build Center lists the missing plugin.

## The Client CA

**Create CA** makes an ECDSA P-256 CA valid for 10 years. Its private key is encrypted with `secret.key` in the
database and never leaves CMDdy. **Download CA** gives the CA certificate, for clients that want to check it.

**Replace CA** makes a new CA: certificates of the old one stop working at once (they are listed as *Old CA*
and can be deleted). Issue new certificates afterwards.

## Issuing Certificates

**+ Issue certificate** asks for:

- **User**: the CMDdy user the certificate belongs to (the `config.yaml` admin included), or *Not linked*.
  Hosts can allow users and groups instead of single certificates. Deleting a user revokes their certificates.
- **Common Name**: the name in the certificate (blank = the user name).
- **Lifetime (Days)**: 1 to 3650; the default is set on the tab.
- **PKCS#12 Password**: protects the `.p12` download (blank = a random password, shown once).
- **Certificate Signing Request**: optional. With a CSR the private key stays on the device and CMDdy only
  signs its public key; only the common name is taken from it.

Without a CSR, CMDdy makes the key and offers it **once**, as a `.p12` file (import it into the browser or the
operating system) and as PEM. CMDdy never stores private keys of issued certificates.

Users see their own certificates under **My Account** and can download the certificate (not the key) again.

## Revoking

**Revoke** (or the bulk action) adds the certificate to CMDdy's revocation list (CRL). The plugin re-reads the
list every minute, so hosts refuse the certificate within a minute **without a reload**. CMDdy also signs a
fresh list every day. Revoked certificates stay listed until they expire; only expired certificates and those
of a replaced CA can be deleted.

## Requiring a Certificate on a Host

In the host editor, **Certificates & TLS > Client Certificate**:

- **Require Client Certificate**: *Required* makes the host ask for a certificate from the CMDdy CA. Plain HTTP
  requests to the host are refused (403), since they can't carry a certificate.
- **Allowed Clients**: a searchable list of users, groups and certificates. Empty = any valid certificate from
  the CMDdy CA. Otherwise only certificates of the picked users, of members of the picked groups, or the picked
  certificates themselves are let in; others get 403. Group membership is read when the configuration is
  applied.

A new certificate for a user who is already allowed works without applying anything. Changing a host's Allowed
Clients, or a group's members, needs an Apply. Layer 4 hosts can't require client certificates.

Sites & Routes shows a **Client Cert** badge on these hosts. It turns red (**Blocked: needs
caddy-revocation-validator**) when the Caddy build in use lacks the plugin, since the host then refuses every
request, and reads **Client Cert Off** while the feature is turned off (the host doesn't ask for a certificate).

## How It Works

CMDdy writes `ca.pem` and `ca.crl` to `<data>/client-ca/`. Each host that requires a certificate gets, in its
`tls` block:

```
client_auth {
	mode require_and_verify
	trust_pool file <data>/client-ca/ca.pem
	verifier revocation {
		mode crl_only
		crl_config {
			work_dir <data>/client-ca/crl-work
			storage_type memory
			update_interval 1m
			signature_validation_mode verify
			crl_file <data>/client-ca/ca.crl
			trusted_signature_cert_file <data>/client-ca/ca.pem
		}
	}
}
```

Certificates linked to a user carry the URI `urn:cmddy:user:<id>`; hosts that allow only some clients match it
(`{http.request.tls.client.san.uris.0}`) and the certificate's serial number (`{http.request.tls.client.serial}`).

Snapshots keep the hosts' requirements but not the CA or the certificates, so restoring an old configuration
never brings back a revoked certificate. Full backups include everything (and `secret.key`).

## Related

- [Certificates and TLS](certificates-tls.md) · [Users and permissions](users-permissions.md) · [Build Center](build-center.md)
