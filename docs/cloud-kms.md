# KEKs in a cloud's KMS

Google Cloud KMS, Azure Key Vault with Managed HSM, and AWS KMS.

**These three are tested against simulated servers and not yet against the real
services.** The servers are written from the vendors' documentation and refuse
what it does not have (`kms/kmstest/cloudfake`). `make test-clouds` runs
`artio-keyringd` against each: a move from hex files, an outage at start and while
running, restarts, wrong files, a rotation of the KMS key and of the KEK, and a
failover. That shows that a provider
follows what is written there, and not that the service does. The
[live check](#the-live-check) is what will show the second, and it has not been
run. HashiCorp Vault Transit and Ranger KMS are tested against the real thing.

How a KEK is wrapped, checked, moved and rotated is the same for every KMS: see
the [README](../README.md#keks-in-a-kms). This page has what differs: the
settings, the identities and the rights.

Four identities, kept apart, and three keys. The names of the KMS and its keys are
what `artio-keyringd key-set` takes as `-kms` and `-kms-key`:

| Identity | Operational key | Restricted key | The approver's key |
|---|---|---|---|
| Custodian (`-custodian`) | wrap | wrap | nothing |
| The primary vault (`-identity`) | open | open | nothing |
| A read-only vault | open | nothing | nothing |
| The approver, on their own machine | nothing | nothing | wrap and open |

Below, "Vault" is whoever opens and "Custodian" whoever wraps; the approver has both
rights, on the third key alone. The custodian's right to read a key's settings is for the
warnings `key-set` prints.

Each identity is a directory with a `kms.env`: the variables below, one `NAME=value` to
a line, where `@file` is a file beside it. For example, the vault's in Google Cloud from
a host elsewhere:

```sh
GOOGLE_KMS_KEY_RING=projects/my-project/locations/europe-west3/keyRings/keyring
GOOGLE_APPLICATION_CREDENTIALS=@vault.json
```

**`kms.env` is all there is.** A variable of the process's own environment is not read,
because a move has two KMSs in one process. The exceptions are what a platform, and no
operator, sets for the machine or the pod: `AWS_CONTAINER_*` (ECS, EKS Pod Identity),
`IDENTITY_ENDPOINT` and `IDENTITY_HEADER` (Azure App Service), the four variables of AKS
workload identity, which are taken together and only when `kms.env` names no Azure
identity, and `ARTIO_TLS_MIN`.

**Where the KMS is belongs to what the approver signed**, and is in the seal of each
wrapped key: the KMS, its key, the address (in AWS the region, the account and the
endpoint; in Google Cloud the endpoint and the key ring; in Azure the vault) and the
certificates of the CA file. Another way to write the same address changes nothing, and
neither does a renewed credential. Another endpoint or CA file is a move, which needs the
approver ([ADR 0004](adr/0004-a-vault-moves-between-kmss-with-approval.md)). The clouds'
certificates come from public CAs and change often, so leave the CA variables unset there
unless a proxy of your own answers in the KMS's place.

The login service is not part of the place. It decides who the vault is and not which KMS
answers, it is held to the cloud's own hosts, and a renewed credential may name another.

**A credential agent is the platform's to name.** `AWS_CONTAINER_*`, `IDENTITY_ENDPOINT`
and `IDENTITY_HEADER` are refused in `kms.env`, because a renewed identity needs nobody's
approval and could have the machine's credential sent elsewhere. The address in the
environment has to be on the machine: loopback, `169.254.170.2`, `169.254.170.23` or
`fd00:ec2::23` in AWS, loopback or link-local in Azure. A file that is to hold a token
of an identity provider (`AZURE_FEDERATED_TOKEN_FILE`, and `credential_source` in Google
Cloud) is sent only if it holds a JWT.

**The platform's identity is one for the machine, whichever `kms.env` asks for it.** So:

- A custodian's directory without a credential of its own is the vault's identity once it
  is on the vault host, and nothing is kept apart. `key-set` warns when the two are the
  same login. Give the custodian and the approver a
  credential each.
- In a move between two accounts, projects or tenants of one cloud, both sides that name
  no credential log in as the same identity. That is right when the other side's key
  grants it (a role of another account in AWS, a service account of another project in
  Google Cloud). If it does not, the move is refused before anything changes. An Azure
  managed identity belongs to one tenant and cannot open a key in another: name an
  application there.

In each case the providers speak HTTPS with the certificate verified, TLS 1.3
(`ARTIO_TLS_MIN=1.2` lowers it), under the estate's proxy rule, and follow no
redirect to another origin. A token or a credential goes only to the service of
that cloud it is for: the KMS, and the login service that the settings below name. A
loopback address is for tests, under `ARTIO_ALLOW_LOOPBACK_HTTP=1`. The metadata and identity
services on the machine itself are plain HTTP, as their vendors make them, and
are never proxied.

## Google Cloud KMS

`-kms gcp-kms`. A key is named by its name in the key ring.

| Variable | What it is |
|---|---|
| `GOOGLE_KMS_KEY_RING` | `projects/<project>/locations/<location>/keyRings/<ring>`, required. The project is named by its id and not its number, so that one place has one name |
| `GOOGLE_KMS_ENDPOINT` | `https://cloudkms.<region>.rep.googleapis.com`, or a Private Service Connect endpoint `https://cloudkms-<name>.p.googleapis.com`, in place of `https://cloudkms.googleapis.com` |
| `GOOGLE_KMS_CACERT` | A CA to verify it, and the token endpoint, with, in place of the system's |
| `GOOGLE_APPLICATION_CREDENTIALS` | A credential file; see below |
| `GOOGLE_KMS_ACCESS_TOKEN_FILE` | A short-lived access token (`gcloud auth print-access-token`), for a custodian. It is not renewed |

The identity, best first:

1. **On Google Cloud**: nothing to set. The service account attached to the
   machine, or bound to the pod by Workload Identity Federation for GKE. The
   machine needs the access scope `cloud-platform` or `cloudkms`.
2. **Elsewhere, with an identity provider**: workload identity federation. The
   file is what `gcloud iam workload-identity-pools create-cred-config` writes,
   with a token file as its source (`--credential-source-file`) and a JWT in it. Other
   sources (a URL, a program, AWS) and other tokens (SAML) are refused.
3. **Elsewhere, without one**: a service account's key, mode 0400.

Set-up:

```sh
gcloud kms keyrings create keyring --location=europe-west3
for k in keyring-operational keyring-restricted keyring-approver; do
  gcloud kms keys create $k --keyring=keyring --location=europe-west3 \
    --purpose=encryption --protection-level=hsm
done
```

| Identity | Role, on the key and not the project | The one permission it is for |
|---|---|---|
| Vault | `roles/cloudkms.cryptoKeyDecrypter` | `cloudkms.cryptoKeyVersions.useToDecrypt` |
| Custodian | `roles/cloudkms.cryptoKeyEncrypter` | `cloudkms.cryptoKeyVersions.useToEncrypt` |
| Custodian, for the warnings | a custom role | `cloudkms.cryptoKeys.get` |

- The data key is made here and encrypted by Cloud KMS, which has no operation
  that makes one. What it is for goes along as additional authenticated data.
  CRC32C checksums are sent and checked both ways, and an answer that does not
  match is discarded and asked for again.
- **When the key rotates** nothing has to be done. A ciphertext names its
  version itself and opens for as long as that version is enabled. Before one is
  destroyed, `key-set rewrap`.
- **Warned about:** a purpose other than encryption, no primary version, a
  primary version that is disabled, scheduled for destruction or destroyed,
  software protection. Older versions are not looked at.
- Cloud KMS names no request in its answers, so `kms_request_id` is empty. Look
  in Cloud Audit Logs for the identity, the key and the time. Data access logs
  have to be turned on for Cloud KMS.

## Azure Key Vault and Managed HSM

`-kms azure-keyvault`. A key is named by its name in the vault, in
lower case and without a version.

| Variable | What it is |
|---|---|
| `AZURE_KMS_VAULT_URL` | `https://<name>.vault.azure.net` or `https://<name>.managedhsm.azure.net`, or the same in Azure Government or Azure China, required. All the keys are in it |
| `AZURE_KMS_CACERT` | A CA to verify it, and the token endpoint, with, in place of the system's |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` | An application. `AZURE_CLIENT_ID` alone is a managed identity assigned to the machine |
| `AZURE_FEDERATED_TOKEN_FILE` | The application's token file (workload identity) |
| `AZURE_CLIENT_SECRET_FILE` | The application's secret, mode 0400 |
| `AZURE_AUTHORITY_HOST` | The login endpoint of the vault's own cloud, which it is when unset. No other is taken |
| `AZURE_KMS_ACCESS_TOKEN_FILE` | A short-lived access token (`az account get-access-token --resource https://vault.azure.net`, or `https://managedhsm.azure.net`), for a custodian. It is not renewed |

The identity, best first:

1. **On Azure**: the managed identity of the machine or the App Service, with
   nothing to set, or workload identity on AKS, whose webhook sets the three
   variables it needs.
2. **Elsewhere, with an identity provider**: an application with a federated
   credential, and its token in `AZURE_FEDERATED_TOKEN_FILE`.
3. **Elsewhere, without one**: an application's secret. The identity of an Azure
   Arc machine, and certificates, are not taken.

Set-up of a Premium vault with HSM keys:

```sh
az keyvault create --name my-vault --resource-group rg --sku premium \
  --enable-rbac-authorization true --enable-purge-protection true
for k in keyring-operational keyring-restricted keyring-approver; do
  az keyvault key create --vault-name my-vault --name $k --kty RSA-HSM --size 3072 --ops wrapKey unwrapKey
done
```

**The built-in roles do not keep wrapping and opening apart** ("Key Vault Crypto
Service Encryption User" has both), so make two custom roles and assign each on
the key's own scope (`<vault resource id>/keys/<name>`):

| Identity | `dataActions` in Key Vault | In Managed HSM (a local role, `az keyvault role definition create`) |
|---|---|---|
| Vault | `Microsoft.KeyVault/vaults/keys/unwrap/action` | `Microsoft.KeyVault/managedHsm/keys/unwrap/action` |
| Custodian | `Microsoft.KeyVault/vaults/keys/wrap/action`, `Microsoft.KeyVault/vaults/keys/read` | `Microsoft.KeyVault/managedHsm/keys/wrap/action`, `Microsoft.KeyVault/managedHsm/keys/read/action` |

Access policies are for a whole vault, so with them the read-only vault could
open the restricted KEK. Use role-based access.

- **The algorithm is pinned**: `RSA-OAEP-256` for an RSA key, `A256KW` for an AES
  key (`oct-HSM`, 256 bits, in a Managed HSM). It is in the stored form, any
  other there is refused before the vault is asked, and nothing falls back to
  RSA-OAEP with SHA-1, RSA1_5 or a shorter AES key.
- **The exact version is stored.** Wrapping reads the key to find the current
  version, which is why the custodian reads it; opening uses the version in the
  stored form. After a rotation, a KEK opens for as long as the version that
  wrapped it is enabled. Before one is disabled, `key-set rewrap`.
- **Neither algorithm takes additional data.** What a KEK is for is held by our
  own seal, as with Ranger KMS.
- **An RSA key's public half is not a secret**, and anyone who may read the key
  has it. They can make a data key that the vault will open without a call that
  wraps, and so a wrapped KEK of their own, if they can also replace the file.
  Give nobody but the custodians the right to read the key, or use an AES key in
  a Managed HSM, where wrapping needs the HSM.
- **Warned about:** disabled, not valid yet, an expiry, the wrong type,
  operations that are missing, software protection, exportable, no purge
  protection. A deleted key is not found, by every operation.
- **A managed identity can be away for some 70 seconds** while Azure updates the
  machine's metadata service, which is longer than the 45 a start waits: the
  start exits, and the supervisor starts it again until it is back.
- `kms_request_id` is a GUID made here and sent as `x-ms-client-request-id`. The
  vault's diagnostic log has it as `correlationId`.

## AWS KMS

`-kms aws-kms`. A key is named by its ARN, never an alias.

| Variable | What it is |
|---|---|
| `AWS_ENDPOINT_URL_KMS` | A FIPS, dual-stack or VPC endpoint in place of `https://kms.<region>.amazonaws.com`, by the name AWS gives it; any other host is refused, and so is one in another region than the key's |
| `AWS_CA_BUNDLE` | A CA to verify it with, in place of the system's |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY_FILE`, `AWS_SESSION_TOKEN_FILE` | An access key |

The identity, best first: with no access key set, the role of the ECS task or of
the EKS pod (Pod Identity), then the role of the instance (IMDSv2). Elsewhere, an
access key, temporary if it can be. IAM roles for service accounts on EKS
(`AWS_WEB_IDENTITY_TOKEN_FILE`) are not taken, and a start that finds one is
refused rather than made as the node.

Set-up: `aws kms create-key` three times, with the default type (`SYMMETRIC_DEFAULT`,
`ENCRYPT_DECRYPT`), and `aws kms enable-key-rotation` on each.

| Identity | Actions, in the key's policy, for that one key |
|---|---|
| Vault | `kms:Decrypt` |
| Custodian | `kms:GenerateDataKey`, and `kms:DescribeKey` for the warnings |

- What a KEK is for goes along as the encryption context, in the entry
  `artio-context`, and CloudTrail logs it. A key policy can hold an identity to
  one vault with `StringLike` on `kms:EncryptionContext:artio-context`, as
  `*vault=<vault id> *`.
- **When the key rotates** nothing has to be done: AWS KMS keeps all of a key's
  material for as long as the key exists.
- **Warned about:** any state but enabled, a scheduled deletion with its date,
  the wrong type or usage, key material that was imported or that expires.
- `kms_request_id` is AWS's own, which CloudTrail has.

## What is tried again

A request is tried up to three times more when the service says that it may be: a
throttle (429; `ThrottlingException`, which AWS sends with a 400), a timeout, any
5xx, a broken connection, a checksum that does not match, and a metadata service
that is being updated. Everything else is final: a denial, a key that is
disabled, scheduled for deletion, destroyed or not there, the wrong key, a
certificate that does not verify. An access token that ran out early is renewed
once.

## The live check

One command for each service, against keys that exist. It creates and deletes
nothing there. It proves that the custodian wraps and may not open, that the
vault opens and may not wrap, that a damaged data key is refused, and that a key
with something wrong with it is warned about.

```sh
make live-kms KMS=gcp-kms        KEY=keyring-live WARN_KEY=keyring-software CUSTODIAN=./custodian VAULT=./vault
make live-kms KMS=azure-keyvault KEY=keyring-live WARN_KEY=keyring-software CUSTODIAN=./custodian VAULT=./vault
make live-kms KMS=aws-kms        KEY=arn:aws:kms:… WARN_KEY=arn:aws:kms:…   CUSTODIAN=./custodian VAULT=./vault
```

What the documentation does not settle, for that check to answer:

| | Assumed here | If it is otherwise |
|---|---|---|
| AWS: the status of `AccessDeniedException` | 400, where the documentation has 403 | Nothing: either is final |
| AWS European Sovereign Cloud (`aws-eusc`) | `kms.<region>.amazonaws.eu`, from the domain and the rule in AWS's own SDK data; its KMS endpoint page was not found | The name does not resolve |
| AWS: the name of a VPC endpoint of KMS | `vpce-….kms.<region>.vpce.amazonaws.com`; the documentation's example has `ec2` for `kms`, and both are taken | It is refused at start |
| Google: the project in an answer | Its id, as it was asked, or its number | Wrapping is refused |
| Google: the answer for a version that is disabled or destroyed | 400, `FAILED_PRECONDITION` | Nothing, unless it is a 5xx, which is tried again |
| Azure: whom a token for a Managed HSM is for | `https://managedhsm.azure.net`, from Microsoft's own libraries | Every request is a 401 |
| Azure: the version of the keys API | `2025-07-01`, in every cloud and in Managed HSM | Every request is a 400 |
| Azure: the two custom roles | Those `dataActions` are enough | A 403 that names what is missing |
| Azure: `x-ms-client-request-id` | It is the log's `correlationId` | The request is found by identity and time |
| TLS 1.3 at each endpoint, Microsoft Entra ID above all | Offered | A start says to set `ARTIO_TLS_MIN=1.2` |

`./custodian` and `./vault` are the two identities, each a directory as above. `WARN_KEY` is a second
key that the custodian may read: one protected by software in Google Cloud or
Azure, a disabled one in AWS. It is never used to wrap or open.
