"""Run the ASP.NET rule samples and negative controls with the released Hayabusa CLI."""
from collections import Counter
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[2]
APPLICATION = ROOT / "hayabusa" / "builtin" / "Application"
RULES = {
    "abort": "App_1309_High_ASPNET-NemesIIS-AbortedRequest.yml",
    "exception": "App_1309_Med_ASPNET-UnhandledException-NemesIIS.yml",
    "compile": "App_1310_High_ASPNET-CompileError-NemesIIS.yml",
    "vb": "App_1310_Low_ASPNET-VBCompileError.yml",
    "viewstate": "App_1316_Low_ASPNET-ViewStateVerificationFailed.yml",
}


@unittest.skipUnless(os.environ.get("HAYABUSA_BIN"), "set HAYABUSA_BIN to a Hayabusa release")
class TestAspnetRules(unittest.TestCase):
    def test_application_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            rules = work / "rules"
            rules.mkdir()
            samples, ids = {}, {}
            for name, filename in RULES.items():
                path = APPLICATION / filename
                shutil.copyfile(path, rules / filename)
                text = path.read_text(encoding="utf-8")
                ids[name] = text.split("\nid: ", 1)[1].splitlines()[0]
                xml = ElementTree.fromstring(text.split("hayabusa-sample-evtx: |", 1)[1])
                samples[name] = {
                    "SourceName": xml.find(".//{*}Provider").get("Name"),
                    "Channel": "Application",
                    "Hostname": "web.example.test",
                    "EventID": int(xml.findtext(".//{*}EventID")),
                    "Data": [(d.text or "").strip() for d in xml.findall(".//{*}EventData/{*}Data")],
                }

            rows, expected = [], Counter()

            def add(sample, match, replacements=None, **overrides):
                record = len(rows) + 1
                data = samples[sample]["Data"].copy()
                for index, value in (replacements or {}).items():
                    data[index - 1] = value  # Match the 1-based %Data[n]% placeholders.
                rows.append({**samples[sample], "RecordNumber": record, "Data": data,
                             "@timestamp": f"2026-12-13T00:00:{record:02d}.000Z", **overrides})
                if match:
                    expected[(record, ids[match])] += 1

            for name in samples:
                add(name, name)
            path = samples["abort"]["Data"][19]
            add("abort", "abort", {2: "要求が中止されました。", 20: path.lower().replace("+", "%20")})
            add("abort", "abort", {20: path.replace("+", " ")})
            add("abort", None, {1: "3005"})
            add("abort", None, SourceName="Other")
            add("abort", None, Channel="System")
            add("abort", None, EventID=1310)
            add("abort", None, {20: "https://example.test/slow.aspx"})
            add("abort", None, {20: "https://example.test/search?q=" + path})
            add("abort", None, {20: path.split("CreateObject")[0], 19: "CreateObject( WScript.Shell"})
            for marker in ("#End", "CreateObject", "WScript.Shell"):
                add("abort", None, {20: path.replace(marker, "unrelated")})
            add("viewstate", "viewstate", {2: "ビューステートの検証に失敗しました。"})
            add("viewstate", None, {1: "4008"})
            pool = r"IIS APPPOOL\NemesIIS-Lab01"
            add("exception", None, {17: pool, 20: "https://example.test/page.aspx"})
            add("vb", "vb", {17: pool})
            add("vb", "vb", {20: "https://example.test/search?q=NEMESIIS"})
            add("compile", "compile", {20: "https://example.test/test?x=Shared+Sub+New"})
            add("compile", "compile", {
                19: r"C:\Windows\WinSxS\amd64_netfx4-aspnet_webadmin_123\default.aspx(1): error BC30451: test",
                20: "https://example.test/test",
            })
            add("vb", None, {19: "Unrelated error", 23: "BC30451"})
            add("compile", None, {1: "3005"})

            self.assert_hits(rules, rows, expected)

    def test_machine_key_registry_access(self):
        rule = ROOT / "hayabusa" / "temp" / "builtin" / "win_security_aspnet_autogenkeys_registry_access.yml"
        rule_id = "8a02565f-8de3-49f1-a0cf-9e10a797632e"
        rows, expected = [], Counter()

        def add(path, match, **overrides):
            record = len(rows) + 1
            rows.append({
                "SourceName": "Microsoft-Windows-Security-Auditing", "Channel": "Security",
                "Hostname": "web.example.test", "EventID": 4663, "RecordNumber": record,
                "@timestamp": f"2026-12-13T01:00:{record:02d}.000Z",
                "ObjectName": path, "ObjectType": "Key", "AccessList": "%%4432\r\n\t",
                "ProcessName": r"C:\Windows\System32\reg.exe", **overrides,
            })
            if match:
                expected[(record, rule_id)] += 1

        sid = "S-1-5-82-100-200-300-400-500"
        machine = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys"
        root = rf"\REGISTRY\USER\{sid}\Software\Microsoft\ASP.NET"
        profile = root + r"\4.0.30319.0"
        add(machine, True, AccessList="%%4435")
        add(machine + "\\" + sid, True)
        add(machine.replace("SOFTWARE", r"SOFTWARE\WOW6432Node"), True)
        for hive in ("HKLM", "HKEY_LOCAL_MACHINE"):
            add(machine.replace(r"\REGISTRY\MACHINE", hive), True)
        add(profile, True)
        add(profile.upper(), True, ProcessName=r"C:\Tools\PowerShell.EXE", AccessList="%%4435")
        # Pools can run as service or custom accounts, not just application pool identities.
        add(root.replace(sid, "S-1-5-20") + r"\v2.0.50727", True, ProcessName=r"C:\Tools\pwsh.exe")
        add(profile.replace(sid, "S-1-5-21-100-200-300-1001"), True)
        add(profile.replace(sid, "S-1-12-1-100-200-300-400"), True)

        add(root, False)
        add(root + r"\Settings", False)
        add(profile.replace(sid, sid + r"\temp"), False)
        add(profile + r"\Diagnostics", False)
        add(profile + r"\AutoGenKeys", False)
        add(profile.replace(sid, sid + "_Classes"), False)
        add(profile.replace("4.0.30319.0", "4x0x30319x0"), False)
        add(profile, False, AccessList="%%4416")
        add(profile, False, AccessList="%%4433")
        add(profile, False, ProcessName=r"C:\Windows\System32\inetsrv\w3wp.exe")
        add(profile, False, ObjectType="File")
        add(profile, False, EventID=4656)
        add(profile, False, Channel="Application")
        self.assert_hits(rule, rows, expected)

    def assert_hits(self, rules, rows, expected):
        binary = Path(os.environ["HAYABUSA_BIN"]).resolve(strict=True)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            source, output = work / "input.jsonl", work / "detections.jsonl"
            source.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            result = subprocess.run(
                [str(binary), "dfir-timeline", "-J", "-E", "-f", str(source), "-r", str(rules),
                 "-c", str(ROOT / "config"), "-w", "-U", "-q", "-N", "-p", "verbose",
                 "-t", "jsonl", "-o", str(output)],
                cwd=binary.parent, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            hits = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertCountEqual(((int(h["RecordID"]), h["RuleID"]) for h in hits), expected.elements())


if __name__ == "__main__":
    unittest.main()
