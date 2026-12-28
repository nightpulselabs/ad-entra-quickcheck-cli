# AD & Mail DNS QuickCheck CLI (Free MIT)

Lightweight, 100% read-only PowerShell CLI that runs **10 core Active Directory & Mail DNS security checks** in seconds — zero external dependencies, zero telemetry.

## Quick Start

```powershell
# Run 8 local Active Directory checks (offline)
.\Get-AdQuickCheck.ps1

# Include SPF & DMARC checks for your mail domain
.\Get-AdQuickCheck.ps1 -MailDomain contoso.com

# Machine-readable JSON output
.\Get-AdQuickCheck.ps1 -MailDomain contoso.com -Json
```

## Included Checks (10 Free Checks)
- **AD-01** KRBTGT password age (>180/365 days)
- **AD-02** Kerberoasting user SPNs
- **AD-03** AS-REP Roasting (`DoesNotRequirePreAuth`)
- **AD-05** Tier-0 Admin group size (language-independent SIDs — EN & DE AD)
- **AD-06** Privileged accounts with `PasswordNeverExpires`
- **AD-10** Accounts with `PasswordNotRequired`
- **AD-11** Default Domain Password Policy strength
- **AD-12** AD Recycle Bin status
- **EX-01** SPF DNS record validation (`-MailDomain`)
- **EX-03** DMARC DNS record & enforcement (`-MailDomain`)

## Need the Full 60-Check Suite?

Upgrade to **[AD & Entra Identity Health Check](https://nightpulselabs.com/tools/ad-entra-identity-health-check.html)** by Nightpulse Labs (`$79` Standard / `$249` MSP Unlimited Clients):
- **60 Read-Only Checks:** 20 Active Directory + 20 Entra ID/M365 + 12 Exchange Online + 8 Hybrid-Bridge
- **Native Windows Desktop GUI** (`start.bat`) with 1-click Read-Only sign-in & module installer
- **Interactive EN/DE HTML Report + Automatic A4 Management PDF** + JSON Diff (`-Compare`) + CSV
- **EU NIS2, CH-DSG & ISO 27001:2022** clickable compliance matrix & Copy-Paste Remediation Playbooks
- **Custom Company Logo Branding** included in both editions

→ [View Details & Preview Free PDF Manuals](https://nightpulselabs.com/tools/ad-entra-identity-health-check.html) · [Get on Gumroad](https://nightpulselabs.gumroad.com/l/ad-entra-identity-health-check)

## Security & Architecture

- **100% Read-Only:** Uses only `Get-AD*` and `Resolve-DnsName` — zero write/modify calls.
- **Zero Telemetry:** No outbound connections except explicit DNS lookups when `-MailDomain` is passed.
- **Runs on Windows PowerShell 5.1 & PowerShell 7+.**

## License

MIT License — see `LICENSE`.
