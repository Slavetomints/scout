# IOC schema spec (v1.0.0)

Brief for the agent building on this. The schema is the source of truth; this file covers what a schema can't express.

## Files

| file | use |
|---|---|
| `ioc.schema.json` | JSON Schema, draft 2020-12. Validates one IOC, or a collection with an `iocs` array. |
| `examples.valid.json` | One minimal example per type (211 types). Every one must validate. |
| `examples.invalid.json` | Array of `{reason, ioc}`. Every `ioc` must be rejected. |

Wire both example files into the test suite before writing any parsing code.

The schema is large, so don't read it end to end. Look up what you need under `$defs`: `type_<name>` for a type, `fields_*` for its detail object, `ioc` for the shared metadata.

## Record shape

Only `type` and `value` are always required.

```json
{"type": "domain", "value": "bad.example.com"}
```

A filled-in record:

```json
{
  "id": "6f1c2f0e-0000-5000-8000-000000000001",
  "type": "ip_port",
  "value": "192.0.2.10:8443",
  "value_defanged": "192[.]0[.]2[.]10:8443",
  "description": "C2 listener recovered from the loader config.",
  "roles": ["c2"],
  "verdict": "malicious",
  "status": "active",
  "confidence": 85,
  "action": "block",
  "first_seen": "2026-12-01T04:12:00Z",
  "last_seen": "2026-12-20",
  "valid_until": "2027-03-20",
  "tlp": "TLP:CLEAR",
  "tags": ["example"],
  "sources": [{"name": "Example Report", "url": "https://blog.example.com/post", "source_type": "osint", "reliability": "B", "credibility": 2}],
  "malware": [{"name": "ExampleLoader"}],
  "attack": [{"technique_id": "T1071.001", "tactic_id": "TA0011"}],
  "relationships": [{"relationship_type": "extracted-from", "target_type": "sha256", "target_value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
  "fields": {
    "port": 8443,
    "protocol": "tcp",
    "asn": "AS64500",
    "geo": {"country": "US"},
    "tls": {"jarm": "2ad2ad0002ad2ad00042d42d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb"}
  }
}
```

## Rules

1. **Unknown keys are errors** at every level, so typos fail loudly. Custom keys are allowed anywhere if they start with `x_`.
2. **Store values fanged.** Refang on input, keep `value` canonical, generate the defanged form for display. Defanged URLs, domains, and IPs are rejected in `value`.
3. **Omit what you don't know.** No nulls, no empty strings, no `"N/A"`.
4. **Never invent enrichment.** Every populated field should trace to a source, the sample, or an enrichment provider.
5. **`verdict`, `status`, and `action` are separate.** What it is, whether it is live, and what to do about it. Don't derive `block` from `malicious`: shared hosting, CDNs, and abused legitimate services are malicious in context and terrible to block.
6. **`value` wins** if it disagrees with something in `fields`.
7. **Never store live secrets.** Tokens and keys get an ID or SHA-256. Full card numbers are rejected; `card_bin` takes 6 to 8 digits.

## What the schema can't check (needs code)

- **Normalization before validating and deduping.** Trim whitespace (not on `detection_rule`). Lowercase hashes, domains, and URL schemes and hosts. Never lowercase URL paths, wallet addresses, mutexes, base64, or command lines. Punycode IDNs, compress IPv6, strip the trailing dot from FQDNs.
- **Dedupe key.** `type` plus normalized `value`, plus `fields.currency` for `crypto_wallet` and `fields.network` for `smart_contract`. UUIDv5 of that key works as `id`.
- **Date logic.** Patterns catch bad formats, not February 30, or `first_seen` after `last_seen`.
- **Hash type.** Length does not identify the algorithm. 32 hex characters could be `md5`, `imphash`, `rich_header_hash`, `ja3`, or `hassh`; 64 could be SHA-256, SHA3-256, or an authentihash. Use surrounding text, and leave it for review when there is none.
- **Domain or file name.** `invoice.zip` and `run.sh` are valid domains by shape. Check against the Public Suffix List and the context around the match.
- **Benign noise.** Filter private and reserved ranges, public resolvers, vendor and reference links, and hashes of empty or common files before anything gets `action: block`.
- **Expiry.** IPs go stale quickly, file hashes basically never do. Set `valid_until` per type rather than one global TTL.
- **References.** `relationships.target_id` is not checked against real records.
- **Checksums.** IBAN, IMEI, and wallet checks are shape only.

## Gotchas

- **YAML input:** quote timestamps. Unquoted ones get parsed into date objects and fail as non-strings.
- **`format` is not used on purpose.** Most validators ignore it by default, so everything is enforced with `pattern`.
- **Patterns end in `$(?!\n)`** so Python and JavaScript both reject a trailing newline. Keep that when adding types.
- **Required detail:** `crypto_wallet`, `smart_contract`, `network_traffic`, `community_id`, `detection_rule`, and `other` each need one key inside `fields`. The catalog lists which.

## Exporting

- **STIX 2.1:** the catalog gives the closest object. STIX `_ref` fields are flattened here (`src_ref` is `src_ip` or `src_host`, `parent_ref` is `parent_name` and friends), so an exporter has to create the referenced objects. Types with no STIX equivalent should go out as an `indicator` or an extension.
- **MISP:** the catalog lists matching attribute types. When there are several (`ip-src` or `ip-dst`), choose from `roles` and `fields.direction`. `misp.type` accepts every MISP attribute type, including ones with no type here.

## Adding a type

Add the name to `$defs.ioc.properties.type.enum`, add a `type_<name>` definition, add its `if`/`then` entry in `$defs.ioc.allOf`, then add one valid and one invalid example. Until then, use `other` with `fields.custom_type`.

## Type catalog

### network

| type | fields def | what | STIX | MISP |
|---|---|---|---|---|
| `ipv4` | `fields_ip` | IPv4 address. | ipv4-addr | ip-src, ip-dst |
| `ipv6` | `fields_ip` | IPv6 address. | ipv6-addr | ip-src, ip-dst |
| `cidr` | `fields_cidr` | IPv4 or IPv6 network range. | ipv4-addr / ipv6-addr | ip-src, ip-dst |
| `ip_port` | `fields_ip` | IP and port pair. IPv6 goes in square brackets. | network-traffic | ip-dst\|port, ip-src\|port |
| `asn` | `fields_asn` | Autonomous system, written AS plus the number. | autonomous-system | AS |
| `domain` | `fields_domain` | Registered domain or any FQDN. Punycode for IDNs; a leading *. wildcard is allowed. | domain-name | domain, hostname, domain\|ip, whois-registrant-email, whois-registrant-phone, whois-registrant-name, whois-registrant-org, whois-registrar, whois-creation-date |
| `host_port` | `fields_domain` | Hostname and port pair. | network-traffic | hostname\|port |
| `onion_address` | `fields_onion` | Tor hidden service host (v3, or legacy v2). | domain-name | onion-address |
| `blockchain_domain` | `fields_domain` | Name in an alternative DNS root (ENS, Unstoppable, Handshake, I2P, Emercoin, etc.). | - | - |
| `url` | `fields_url` | Full URL, fanged. hxxp and [.] are rejected; put those in value_defanged. | url | url, link |
| `uri` | `fields_uri` | Any other URI or protocol-handler string (ms-msdt:, search-ms:, data:, mailto:, file:). | url | uri |
| `url_path` | `fields_uri` | URL path, query or path pattern without the host. | - | uri |
| `mac_address` | `fields_mac` | 48-bit MAC, colon separated. | mac-addr | mac-address |
| `eui64` | `fields_mac` | 64-bit EUI address, colon separated. | - | mac-eui-64 |
| `port` | `fields_banner` | Port, optionally with protocol: 4444 or 4444/tcp. | network-traffic | port |
| `network_traffic` | `fields_traffic` (needs `protocols`) | Flow, connection or beacon pattern. value is a short label; the detail goes in fields. | network-traffic | - |
| `community_id` | `fields_traffic` (needs `protocols`) | Community ID v1 flow hash. | network-traffic | community-id |
| `user_agent` | `fields_http` | HTTP User-Agent string. | network-traffic | user-agent |
| `http_header` | `fields_http` | Distinctive header, as "Name: value". | network-traffic | - |
| `http_method` | `fields_http` | Unusual HTTP verb. | network-traffic | http-method |
| `cookie` | `fields_http` | Cookie name or name=value. | network-traffic | cookie |
| `http_body_pattern` | `fields_http` | Distinctive request or response body content. | network-traffic | pattern-in-traffic |
| `html_title` | `fields_http` | Page title used for pivoting. | - | - |
| `favicon_hash` | `fields_fingerprint` | Favicon hash. Shodan style mmh3 is a signed integer; md5 and sha256 also accepted. | - | favicon-mmh3 |
| `dom_hash` | `fields_fingerprint` | Hash of a page DOM structure. | - | dom-hash |
| `ja3` | `fields_fingerprint` | JA3 TLS client fingerprint. | network-traffic | ja3-fingerprint-md5 |
| `ja3s` | `fields_fingerprint` | JA3S TLS server fingerprint. | network-traffic | - |
| `ja4` | `fields_fingerprint` | JA4 TLS client fingerprint. | - | - |
| `ja4s` | `fields_fingerprint` | JA4S TLS server fingerprint. | - | - |
| `ja4h` | `fields_fingerprint` | JA4H HTTP client fingerprint. | - | - |
| `ja4x` | `fields_fingerprint` | JA4X certificate fingerprint. | - | - |
| `ja4t` | `fields_fingerprint` | JA4T or JA4TS TCP fingerprint. | - | - |
| `ja4ssh` | `fields_fingerprint` | JA4SSH session fingerprint. | - | - |
| `jarm` | `fields_fingerprint` | JARM active TLS server fingerprint. | - | jarm-fingerprint |
| `hassh` | `fields_fingerprint` | HASSH SSH client fingerprint. | - | hassh-md5 |
| `hassh_server` | `fields_fingerprint` | HASSH SSH server fingerprint. | - | hasshserver-md5 |
| `ssh_host_key` | `fields_ssh` | SSH key fingerprint, SHA256:base64 or colon-separated MD5. | - | ssh-fingerprint |
| `ssh_public_key` | `fields_ssh` | Full SSH public key, such as an attacker entry in authorized_keys. | - | - |
| `x509_fingerprint` | `fields_cert` | X.509 certificate thumbprint (MD5, SHA-1 or SHA-256). | x509-certificate | x509-fingerprint-md5, x509-fingerprint-sha1, x509-fingerprint-sha256 |
| `x509_serial` | `fields_cert` | Certificate serial number in hex. | x509-certificate | - |
| `x509_subject` | `fields_cert` | Certificate subject or issuer DN. | x509-certificate | - |
| `dns_record` | `fields_dns` | DNS answer content worth pivoting on (TXT payload, CNAME target, SPF string). | domain-name | dns-soa-email |
| `dns_query` | `fields_dns` | Queried name or tunneling pattern. | network-traffic | - |
| `service_banner` | `fields_banner` | Service banner text. | - | - |
| `wifi_ssid` | `fields_wireless` | Wireless network name. | - | - |
| `tunnel_id` | `fields_tunnel` | Tunnel or mesh identifier (cloudflared, ngrok, Tailscale, VS Code tunnels, etc.). | - | - |

### file

| type | fields def | what | STIX | MISP |
|---|---|---|---|---|
| `md5` | `fields_file` | MD5 file hash. | file | md5, filename\|md5 |
| `sha1` | `fields_file` | SHA-1 file hash. | file | sha1, filename\|sha1 |
| `sha224` | `fields_file` | SHA-224 file hash. | file | sha224, filename\|sha224 |
| `sha256` | `fields_file` | SHA-256 file hash. | file | sha256, filename\|sha256, malware-sample |
| `sha384` | `fields_file` | SHA-384 file hash. | file | sha384, filename\|sha384 |
| `sha512` | `fields_file` | SHA-512 file hash. | file | sha512, filename\|sha512 |
| `sha512_224` | `fields_file` | SHA-512/224 file hash. | file | sha512/224, filename\|sha512/224 |
| `sha512_256` | `fields_file` | SHA-512/256 file hash. | file | sha512/256, filename\|sha512/256 |
| `sha3_224` | `fields_file` | SHA3-224 file hash. | file | sha3-224, filename\|sha3-224 |
| `sha3_256` | `fields_file` | SHA3-256 file hash. | file | sha3-256, filename\|sha3-256 |
| `sha3_384` | `fields_file` | SHA3-384 file hash. | file | sha3-384, filename\|sha3-384 |
| `sha3_512` | `fields_file` | SHA3-512 file hash. | file | sha3-512, filename\|sha3-512 |
| `ssdeep` | `fields_file` | ssdeep fuzzy hash. | file | ssdeep, filename\|ssdeep |
| `tlsh` | `fields_file` | TLSH locality-sensitive hash. | file | tlsh, filename\|tlsh |
| `imphash` | `fields_file` | PE import hash. | file | imphash, filename\|imphash |
| `impfuzzy` | `fields_file` | Fuzzy PE import hash. | file | impfuzzy, filename\|impfuzzy |
| `pehash` | `fields_file` | PE structural hash. | file | pehash, filename\|pehash |
| `authentihash` | `fields_file` | Authenticode hash of a PE. | file | authentihash, filename\|authentihash |
| `rich_header_hash` | `fields_file` | MD5 of the PE Rich header. | file | - |
| `telfhash` | `fields_file` | ELF symbol hash. | file | telfhash |
| `gimphash` | `fields_file` | Go import hash. | file | - |
| `symhash` | `fields_file` | Mach-O symbol hash. | file | - |
| `cdhash` | `fields_file` | macOS code directory hash. | file | cdhash |
| `permhash` | `fields_file` | Hash of declared permissions (extensions, APKs). | file | - |
| `icon_dhash` | `fields_file` | VirusTotal style icon difference hash. | file | - |
| `vhash` | `fields_file` | VirusTotal vhash. | file | vhash, filename\|vhash |
| `sdhash` | `fields_file` | sdhash similarity digest. | file | - |
| `file_name` | `fields_file` | File name or name pattern. | file | filename, filename-pattern |
| `file_path` | `fields_file` | Full file path. | file | filename |
| `directory` | `fields_path` | Directory used for staging or drops. | directory | - |
| `unc_path` | `fields_path` | UNC or WebDAV path. | file | - |
| `pdb_path` | `fields_file` | PDB debug path. | file | pdb |
| `dotnet_guid` | `fields_file` | .NET MVID or TypeLib GUID. | file | - |
| `elf_build_id` | `fields_file` | GNU or Go build ID. | file | - |
| `byte_pattern` | `fields_memory` | Hex byte sequence. ?? wildcards and [n-m] jumps allowed. | artifact | pattern-in-file, pattern-in-memory, hex |
| `file_string` | `fields_text` | Distinctive string from a file or memory. | artifact | pattern-in-file |
| `code_signing_identity` | `fields_cert` | Signer name or team abused to sign malware. | x509-certificate | - |
| `document_metadata` | `fields_file` | Author, last modified by, template or RSID value from a document. | file | - |
| `lnk_metadata` | `fields_file` | Machine ID, MAC or volume serial from a shortcut. | file | - |
| `artifact` | `fields_artifact` | Raw captured object. value is its hash or a retrieval URL. | artifact | attachment, malware-sample |

### host

| type | fields def | what | STIX | MISP |
|---|---|---|---|---|
| `process` | `fields_process` | Process name or a described process event. | process | process-state |
| `command_line` | `fields_process` | Command line or fragment. | process | - |
| `process_tree` | `fields_process` | Parent to child chain, joined with " > ". | process | - |
| `clickfix_command` | `fields_process` | Paste-and-run command from a ClickFix, FileFix or similar lure. | process | - |
| `registry_key` | `fields_registry` | Registry key path. | windows-registry-key | regkey |
| `registry_value` | `fields_registry` | Registry value: full path ending in the value name. | windows-registry-key | regkey\|value |
| `mutex` | `fields_sync` | Mutex name. | mutex | mutex |
| `named_pipe` | `fields_sync` | Named pipe. | file | named pipe |
| `sync_object` | `fields_sync` | Event, semaphore, mailslot, section, atom, ALPC port or Unix socket. | - | - |
| `windows_service` | `fields_service` | Service name or display name. | process | windows-service-name, windows-service-displayname |
| `driver` | `fields_driver` | Kernel driver, including BYOVD. | file | - |
| `kernel_module` | `fields_driver` | Linux kernel module, eBPF program or macOS kext. | - | - |
| `scheduled_task` | `fields_sched` | Windows scheduled task. | - | windows-scheduled-task |
| `cron_job` | `fields_sched` | Cron entry. | - | - |
| `systemd_unit` | `fields_sched` | systemd unit name. | - | - |
| `launchd_item` | `fields_sched` | macOS LaunchAgent or LaunchDaemon label or plist path. | - | - |
| `wmi_subscription` | `fields_wmi` | WMI event filter, consumer or binding. | - | - |
| `persistence_location` | `fields_config` | Any other autostart point (startup folder, shell profile, login item, PAM, LSA). | - | - |
| `user_account` | `fields_account` | Local or domain account name. | user-account | target-user |
| `windows_sid` | `fields_account` | Windows security identifier. | user-account | - |
| `machine_name` | `fields_machine` | Host or NetBIOS name, such as an attacker workstation in logon events. | - | target-machine |
| `com_object` | `fields_com` | COM CLSID. | - | - |
| `loaded_module` | `fields_module` | DLL, SO or dylib side-loading or hijacking pair. | file | - |
| `api_call` | `fields_api` | API function, syscall or API hash. | - | - |
| `memory_region` | `fields_memory` | Suspicious memory region. | - | pattern-in-memory |
| `log_event` | `fields_event` | Log event signature, as provider/event ID or a message pattern. | - | - |
| `software` | `fields_software` | Software seen on host, including dual-use tools. | software | - |
| `rmm_tool` | `fields_software` | Remote management tool abused for access. Tenant or relay IDs go in fields. | software | - |
| `window_title` | `fields_text` | Window title. | process | - |
| `environment_variable` | `fields_text` | Environment variable set or read by malware. | process | - |
| `config_change` | `fields_config` | Security-relevant config change (AV exclusion, firewall rule, hosts file, GPO, audit off). | - | - |
| `firmware_component` | `fields_firmware` | UEFI module, bootloader or device firmware artifact. | - | - |
| `usb_device` | `fields_hw` | USB device, as VID_xxxx&PID_xxxx with an optional serial. | - | - |
| `volume_serial` | `fields_hw` | Volume serial number. | - | - |
| `web_shell` | `fields_file` | Web shell path, parameter or marker. | file | - |

### email

| type | fields def | what | STIX | MISP |
|---|---|---|---|---|
| `email_address` | `fields_email` | Email address. | email-addr | email, email-src, email-dst, target-email, email-reply-to |
| `email_display_name` | `fields_email` | Sender or recipient display name. | email-addr | email-src-display-name, email-dst-display-name |
| `email_subject` | `fields_email` | Subject line. | email-message | email-subject |
| `email_message_id` | `fields_email` | Message-ID header value. | email-message | email-message-id |
| `email_header` | `fields_email` | Any other header, as "Name: value". | email-message | email-header |
| `email_body` | `fields_email` | Distinctive body text. | email-message | email-body |
| `email_attachment` | `fields_email` | Attachment file name. | email-message | email-attachment |
| `email_mailer` | `fields_email` | X-Mailer or sending tool string. | email-message | email-x-mailer |
| `email_mime_boundary` | `fields_email` | MIME boundary string or pattern. | email-message | email-mime-boundary |
| `email_thread_index` | `fields_email` | Thread-Index header. | email-message | email-thread-index |
| `dkim` | `fields_email` | DKIM domain, selector or signature. | email-message | dkim, dkim-signature |
| `mailbox_rule` | `fields_mailrule` | Malicious inbox or transport rule. | - | - |

### cloud_identity

| type | fields def | what | STIX | MISP |
|---|---|---|---|---|
| `aws_account_id` | `fields_cloud` | AWS account ID. | - | - |
| `aws_access_key_id` | `fields_cloud` | AWS key or principal unique ID. Never store the secret key. | - | - |
| `aws_arn` | `fields_cloud` | AWS ARN. | - | - |
| `azure_tenant_id` | `fields_cloud` | Entra tenant ID. | - | - |
| `azure_application_id` | `fields_oauth` | Entra application or service principal ID. | - | azure-application-id |
| `gcp_project` | `fields_cloud` | GCP project ID. | - | - |
| `gcp_service_account` | `fields_cloud` | GCP service account email. | - | - |
| `cloud_resource` | `fields_cloud` | Any other cloud resource (instance, function, snapshot, AMI, worker). | - | - |
| `storage_bucket` | `fields_cloud` | Object storage bucket or container. | - | - |
| `cloud_api_call` | `fields_cloud_api` | Cloud control plane action. | - | - |
| `oauth_app` | `fields_oauth` | OAuth app name or client ID. | - | - |
| `user_principal_name` | `fields_identity` | UPN or eduPersonPrincipalName. | user-account | eppn |
| `sign_in_event` | `fields_identity` | Suspicious authentication pattern. | - | - |
| `session_or_token_id` | `fields_identity` | Session, token or correlation ID. Identifiers only, never the live secret. | - | - |
| `device_id` | `fields_identity` | Registered device ID. | - | - |
| `kerberos_artifact` | `fields_identity` | Ticket, SPN or encryption type tied to Kerberos abuse. | - | - |
| `container_image` | `fields_container` | Container image reference. | - | - |
| `container_digest` | `fields_container` | Image digest. | - | - |
| `container_id` | `fields_container` | Container ID or name. | - | - |
| `kubernetes_resource` | `fields_k8s` | Kubernetes object, as namespace/kind/name. | - | - |
| `saas_webhook` | `fields_saas` | Webhook used for C2 or exfil (Discord, Slack, Teams, etc.). | url | - |
| `saas_artifact` | `fields_saas` | Workspace, app, form, doc or other SaaS object ID. | - | - |

### supply_chain_ai

| type | fields def | what | STIX | MISP |
|---|---|---|---|---|
| `package` | `fields_package` | Software package as a purl. | software | purl |
| `code_repository` | `fields_repo` | Source repository URL. | url | github-repository |
| `git_commit` | `fields_repo` | Commit hash (short or full). | - | git-commit-id |
| `code_platform_account` | `fields_repo` | GitHub, npm, PyPI or similar account or org. | user-account | github-username, github-organisation |
| `ci_workflow` | `fields_ci` | CI/CD workflow, action or runner. | - | - |
| `chromium_extension_id` | `fields_extension` | Chrome, Edge or other Chromium extension ID. | software | chrome-extension-id, edge-extension-id |
| `firefox_extension_id` | `fields_extension` | Firefox add-on ID (GUID or email form). | software | - |
| `ide_extension_id` | `fields_extension` | VS Code or Open VSX extension, as publisher.name. | software | - |
| `ai_model` | `fields_ai` | Model or dataset artifact. | - | - |
| `mcp_server` | `fields_ai` | Malicious or abused MCP server. | - | - |
| `prompt_injection` | `fields_ai` | Injected or malicious prompt text. | - | - |
| `agent_config` | `fields_ai` | Planted AI agent config, skill, rule or memory file. | - | - |

### mobile_telecom

| type | fields def | what | STIX | MISP |
|---|---|---|---|---|
| `android_package` | `fields_mobile` | Android package name. | software | mobile-application-id |
| `ios_bundle_id` | `fields_mobile` | iOS or macOS bundle ID. | software | mobile-application-id |
| `apple_team_id` | `fields_mobile` | Apple Developer Team ID. | x509-certificate | - |
| `mdm_profile` | `fields_mobile` | Malicious MDM or configuration profile. | - | - |
| `phone_number` | `fields_telecom` | Phone number in E.164. | - | phone-number |
| `sms_sender_id` | `fields_telecom` | SMS short code or alphanumeric sender. | - | - |
| `premium_number` | `fields_telecom` | Premium rate number. | - | prtn |
| `imei` | `fields_telecom` | Device IMEI. | - | - |
| `imsi` | `fields_telecom` | Subscriber IMSI. | - | - |
| `iccid` | `fields_telecom` | SIM ICCID. | - | - |

### actor

| type | fields def | what | STIX | MISP |
|---|---|---|---|---|
| `crypto_wallet` | `fields_wallet` (needs `currency`) | Wallet address. fields.currency is required and turns on format checks for common chains. | - | btc, dash, xmr |
| `crypto_transaction` | `fields_chain_tx` | Transaction hash. | - | - |
| `smart_contract` | `fields_contract` (needs `network`) | Contract used for payload or C2 hosting (EtherHiding style). fields.network is required. | - | - |
| `telegram_account` | `fields_comms` | Telegram username, numeric ID or bot. | user-account | - |
| `discord_id` | `fields_comms` | Discord snowflake (user, server or channel). | user-account | - |
| `tox_id` | `fields_comms` | Tox ID. | user-account | - |
| `session_messenger_id` | `fields_comms` | Session messenger account ID. | user-account | - |
| `jabber_id` | `fields_comms` | XMPP address. | user-account | jabber-id |
| `matrix_id` | `fields_comms` | Matrix user or room. | user-account | - |
| `messaging_handle` | `fields_comms` | Handle on any other messenger (Signal, SimpleX, Threema, Wire, Wickr). | user-account | - |
| `social_account` | `fields_comms` | Social media account. | user-account | twitter-id |
| `forum_handle` | `fields_forum` | Cybercrime forum or market handle. | user-account | - |
| `persona` | `fields_persona` | Fake or claimed identity used by an actor. Not for real private individuals. | identity | full-name |
| `pgp_fingerprint` | `fields_pgp` | PGP fingerprint or key ID. | - | pgp-public-key |
| `ransom_note` | `fields_ransom` | Ransom note file name or text marker. | - | - |
| `ransomware_extension` | `fields_ransom` | Extension added to encrypted files. | - | - |
| `ransomware_victim_id` | `fields_ransom` | Victim, affiliate or campaign ID from a note or panel. | - | - |
| `malware_config_value` | `fields_malconfig` | Extracted config value (watermark, botnet ID, campaign ID, key). | - | - |
| `phishing_kit` | `fields_kit` | Phishing kit name, marker or resource path. | - | - |
| `web_tracker_id` | `fields_tracker` | Analytics, ads or captcha site ID used for pivoting. | - | - |

### financial

| type | fields def | what | STIX | MISP |
|---|---|---|---|---|
| `iban` | `fields_finance` | IBAN, no spaces. | - | iban |
| `bic` | `fields_finance` | BIC or SWIFT code. | - | bic |
| `bank_account` | `fields_finance` | Bank account number. | - | bank-account-nr |
| `aba_routing_number` | `fields_finance` | US ABA routing number. | - | aba-rtn |
| `card_bin` | `fields_finance` | Card BIN or IIN, 6 to 8 digits. Full card numbers are rejected on purpose. | - | bin |
| `payment_account` | `fields_finance` | Account on a payment platform. | - | - |

### ics_physical

| type | fields def | what | STIX | MISP |
|---|---|---|---|---|
| `ics_command` | `fields_ics` | OT protocol command, register or tag. | - | - |
| `physical_item` | `fields_physical` | Physical item (rogue device, mailed QR letter, skimmer). | - | - |

### context

| type | fields def | what | STIX | MISP |
|---|---|---|---|---|
| `vulnerability` | `fields_vuln` | CVE ID. | vulnerability | vulnerability |
| `weakness` | `fields_vuln` | CWE ID. | - | weakness |
| `cpe` | `fields_software` | CPE name. | software | cpe |
| `attack_technique` | `fields_attack` | MITRE ATT&CK or ATLAS technique ID. | attack-pattern | - |
| `detection_rule` | `fields_rule` (needs `rule_format`) | Rule or query. value holds the rule text; fields.rule_format is required. | indicator | snort, suricata, bro, zeek, yara, stix2-pattern, sigma, kusto-query, cortex |
| `other` | `fields_other` (needs `custom_type`) | Escape hatch for anything not covered. fields.custom_type is required. | - | other, text |
