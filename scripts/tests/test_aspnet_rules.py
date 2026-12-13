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
    "exception": "App_1309_Med_ASPNET-UnhandledException-NemesIIS.yml",
    "compile": "App_1310_High_ASPNET-CompileError-NemesIIS.yml",
    "vb": "App_1310_Low_ASPNET-VBCompileError.yml",
    "viewstate": "App_1316_Low_ASPNET-ViewStateVerificationFailed.yml",
}


@unittest.skipUnless(os.environ.get("HAYABUSA_BIN"), "set HAYABUSA_BIN to a Hayabusa release")
class TestAspnetRules(unittest.TestCase):
    def test_application_log(self):
        binary = Path(os.environ["HAYABUSA_BIN"]).resolve(strict=True)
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

            def add(sample, match, replacements=None):
                record = len(rows) + 1
                data = samples[sample]["Data"].copy()
                for index, value in (replacements or {}).items():
                    data[index - 1] = value  # Match the 1-based %Data[n]% placeholders.
                rows.append({**samples[sample], "RecordNumber": record, "Data": data,
                             "@timestamp": f"2026-12-13T00:00:{record:02d}.000Z"})
                if match:
                    expected[(record, ids[match])] += 1

            for name in samples:
                add(name, name)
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
            self.assertEqual(Counter((int(h["RecordID"]), h["RuleID"]) for h in hits), expected)


if __name__ == "__main__":
    unittest.main()
