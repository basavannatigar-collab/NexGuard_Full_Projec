# NexGuard Scan History Evidence

- Account: `basavannatigar@gmail.com`
- Captured (UTC): `2026-12-17T16:46:23+00:00`
- Run tag: `f9eabf2caffa`
- Scanner: authenticated local Flask API; URLs were submitted only as text and never opened/resolved.
- External URL/hash lookups: disabled for every submitted scan.

## Results

| Category | Submitted / verified | Sample scan IDs |
|---|---:|---|
| Local feed match | 20 | `NG-1AA763C783`, `NG-22DEF734FA`, `NG-D19A97A077` |
| Phishing wording | 20 | `NG-E48B677914`, `NG-4F85EB6E0E`, `NG-03F680B876` |
| Lookalike domain | 10 | `NG-1CC70AC941`, `NG-1504C3A574`, `NG-403F2AA1BC` |
| Punycode / IDN | 10 | `NG-7E6593A6DC`, `NG-8C75A9C908`, `NG-5701E10761` |
| IPv4 literal | 5 | `NG-DC56C81A3B`, `NG-52CF906DA8`, `NG-B1BBAF4FD6` |
| User-info @ authority | 5 | `NG-DC69C6E48C`, `NG-C7587D96F9`, `NG-D6D174FA66` |
| Shortener host | 10 | `NG-58989B6F6B`, `NG-405C9D2292`, `NG-78FCB72C76` |
| HTTP / unusual port | 10 | `NG-55FB5365E9`, `NG-84D42E1AA8`, `NG-A676892291` |
| Legitimate control | 20 | `NG-41D780007F`, `NG-C62AE0BAAB`, `NG-DBF10649A8` |
| Safe synthetic file | 11 | `NG-760267213E`, `NG-F74CACFC5E`, `NG-D457FBB513` |
| QR: URL | 1 | `NG-5CBBC2E8AA` |
| QR: Phishing-style URL | 1 | `NG-E588FD4531` |
| QR: Plain text | 1 | `NG-51B6D435E1` |
| QR: vCard | 1 | `NG-BCCB89B7FE` |
| QR: Wi-Fi | 1 | `NG-227648AE58` |
| QR: UPI-like string | 1 | `NG-BF6A0E9915` |
| QR: Email | 1 | `NG-457763ACEB` |
| QR: Phone | 1 | `NG-FD2514F39E` |
| QR: SMS | 1 | `NG-834C0795FC` |
| QR: Unrecognized payload | 1 | `NG-E1BC620E3D` |
| APK sample | 1 | `NG-6EEEE6C50A` |
| Malformed URL rejection checks (not stored as scans) | 10 rejected | — |
| New entries created by this run | 132 (110 URL, 11 FILE, 10 QR, 1 APK) | — |
| Pre-existing account history before this run | 1 URL | — |
| Total account history entries after run | 133 (111 URL, 11 FILE, 10 QR, 1 APK) | — |

Every URL scan response was checked for local-only consent. The account history was fetched through the authenticated API after scanning. This evidence describes scanner requests and saved records; a no-detection result is not proof of safety.

## APK analyzer result

- Scan ID: `NG-6EEEE6C50A`
- Status / risk: `no_detection` / `LOW`
- Analyzer notes: `No analyzer error reported.`
