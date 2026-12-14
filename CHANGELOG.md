# Changes

## Unreleased [xxxx/xx/xx]

- Added a high-severity Application 1309 rule for aborted ASP.NET requests (code 3001) with NemesIIS compiler and shell indicators in the same URL path. Ordinary timeouts alone do not trigger it. (@YamatoSecurity)
- Added Application log rules for ASP.NET web events that NemesIIS (CVE-2026-142748) exploitation and forged ViewState can leave: a compilation error (1310) or unhandled exception (1309) for a request that carries NemesIIS exploit strings or targets the WinSxS `aspnet_webadmin` page, any VB compilation error (1310), and a failed ViewState verification (1316). The rules match the numeric ASP.NET event codes, so they also work when the messages are localized. (#1139) (@YamatoSecurity)
- Added temporary detections for exploitation of NemesIIS (CVE-2026-142748), the ASP.NET remote code execution flaw in IIS, in `hayabusa/temp`: the IIS worker starting the VB.NET compiler, command lines from the published exploit tooling, ASP.NET machine-key discovery, and reads of the WinSxS web administration page and the auto-generated machine-key registry keys (the last two need object access auditing). They are copies of rules in SigmaHQ pull requests #6744, #6747, #6748 and #6750, which are not merged yet. `config/exclude_rules.txt` lists the IDs the upstream rules will have after conversion, so they do not load twice once merged. (@YamatoSecurity)
- The temporary *ASP.NET Auto-Generated Machine Key Registry Access* rule now also detects reads of the machine keys in an application pool's own profile (`HKU\<SID>\Software\Microsoft\ASP.NET\<version>`), where ASP.NET keeps them when the pool loads its user profile (`loadUserProfile=true`). (#1140) (@YamatoSecurity)
- `pivot-keywords-list` now writes four files: `Users` (`SubjectUserName`, `TargetUserName` and `User` combined), `IP Addresses` (all source and destination IP address fields combined), `Processes` and `Command Lines`. The logon ID and `Source Computers` (`WorkstationName`) categories are removed: logon IDs only mean something with their host and logon time, and workstation names were mostly random names from brute-force attempts. (@YamatoSecurity)
- Add scoped Defender `Old_Value` and `Feature_Name` aliases for the raw `Old Value` and `Feature Name` fields. Keep Security and SMB field names unchanged. (sigma-to-hayabusa-converter #57) (@YamatoSecurity)
- Fixed and extended `config/windows_versions.csv`, which `computer-metrics` uses to name the Windows version: corrected the Windows 10 21H2 and 22H2 rows, added Windows 10 1511, 1703 and 1909 and Windows 11 25H2, 26H1 and 26H2, and labelled builds 14393 and 17763 as Windows 10 1607 and 1809 as well as Server 2016 and 2019. (#1127) (@GTosetti)

## v3.5.0 [2025/09/16]

- Updated all Hayabusa rules' date format to the latest Sigma specification. (#915) (@yamatosecurity)

## v2.17.0 [2024/10/19]

- Updated the Hayabusa `count` rules to correlation rules. (@yamatosecurity)

## v2.17.0 [2024/10/03]

- Bug fix: Two rules were causing errors because we deleted `rules/config/regex/LOLBAS_paths.txt`. The rules now do not reference any external file. (#730) (@yamatosecurity)

## v2.17.0 [2024/10/01]

- Deprecate the use of regular expression wordlists (`regexes` and `allowlist` fields) inside rules. Instead, the regular expressions will be in normal lists inside the rule. (#725) (@yamatosecurity)

## v2.15.0 [2024/06/04]

- The windash modifier (ex: `|windash|contains`) is now left as is and we do not convert these to more compatible rules now that Hayabusa supports windash natively as of version 2.15.0. (#646) (@fukusuket)

## v2.13.0 [2024/03/27]

- Updated the `proven_rules.txt` file. (@YamatoSecurity)

## v2.13.0 [2024/03/24]

- Newly created rules are assigned with new UUIDv4 IDs. (#629) (@fukusuket)
- Fixed a bug where `logsource_mapping.py` was creating rules with `near` conditions. (#632) (@fukusuket)
- Refactored `logsource_mapping.py` and adding unit tests. (#627) (@fukusuket)
- Updated `exclude_rules.txt`. (@fukusuket)

## v2.13.0 [2024/03/22]

- Bug fix: the `null` keyword was converted to an empty string. This may have been a regression when comments were left as is. Now `null` keywords are being convert correctly. (#620) (@fukusuket)
- `|contains|windash` modifier is now being converted to a usable form. (#622) (@fukusuket)

## v2.13.0-dev [2024/01/19]

- Comments in Sigma rules are left as is. Before, they would be stripped after conversion. (#568) (@fukusuket)
- Package management for the sigma conversion backend is now handled by [Poetry](https://python-poetry.org/) and static code analysis is performed by [Ruff](https://github.com/astral-sh/ruff). (#567) (@fukusuket)

## v2.12.0 [2023/12/19]

- Added field mapping support for registry rules (`service:`: `registry_add`, `registry_set`, `registry_event`) to detect built-in Windows event logs (`Security EID 4657`). Before, only Sysmon (`EID 12, 13, 14`) logs would be able to be detected. (#476) (@fukusuket)
- Added checks for ignoring rules that use field modifiers that Hayabusa does yet not support. (Ex: `|expand`) (#553, #554) (@fukusuket)

## v2.6.0 [2023/07/06]

- Added support for `category: antivirus`. (#456) (@fukusuket)

## v2.6.0 [2023/07/02]

There is now a field mapping check for `process_creation` rules.
There were about 60 `process_creation` rules that were being generated for `Security 4688` events, however, they were looking for fields that only exist in `Sysmon 1` so there was no need for them.
These incompatible `Security 4688` rules are no longer being created which will speed up processing time.
Also, `IntegrityLevel`, `User` and other fields are now being mapped to the correct field name and data type providing more accurate results.
This was all done thanks to Fukusuke Takahashi.

Details: https://github.com/Yamato-Security/hayabusa-rules/pull/445

## v2.5.1 [2023/05/14]

Rule converter was completely rewritten to only convert the `logsource` to `Channel` and `EventID` and leave everything else as the original sigma rule. (#396) (@fukusuket)
This makes reading the converted rules much easier as well as improves speed.

## v2.4.0 [2023/04/28]

Started to self host config files when converting rules from Sigma as the sigmac tool is deprecated and not updated anymore.

## v2.3.0 [2023/03/24]

`deprecated` and `unsupported` sigma rules are now also being added to the hayabusa-rules repository.

## v2.2.2 [2023/02/22]

Hayabusa now supports rules that use `base64offset|contains`.

## v1.8.1 [2022/12/14]

Fixed a bug when rules with fields with `null` values would not be converted properly.

## v1.8.1 [2022/12/06]

Stopped fixing regular expressions in `|re` fields during sigma rule conversion to work with the regex crate as we fixed the regular expressions upstream.

## v1.8.1 [2022/10/4]

Automatically update sigma rules daily.

## v1.4.2 [2022/07/20]

Include Channel in rule filename.

## v1.2.2 [2022/05/21]

Deprecated Japanese localization support: `title_jp`, `details_jp`, `description_jp`
