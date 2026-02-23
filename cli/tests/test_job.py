from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_cli.job import load_job, to_plan_request


class JobTests(unittest.TestCase):
    def test_load_job_and_plan_request(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "job.yml"
            p.write_text(
                """
name: demo
target:
  url: "https://example.com"
whitelist:
  domains: ["example.com"]
steps:
  - action: navigate
    url: "https://example.com"
  - action: snapshot
  - action: fill
    selector: "#q"
    value: "${Q}"
""",
                encoding="utf-8",
            )

            old = os.environ.get("Q")
            os.environ["Q"] = "hello"
            try:
                spec = load_job(p)
                body = to_plan_request(spec)
            finally:
                if old is None:
                    os.environ.pop("Q", None)
                else:
                    os.environ["Q"] = old

            self.assertEqual(body["target_url"], "https://example.com")
            self.assertIn("whitelist", body)
            self.assertEqual(body["whitelist"]["domains"], ["example.com"])
            self.assertEqual(body["actions"][0]["Open"]["url"], "https://example.com")
            self.assertEqual(body["actions"][1], "Snapshot")
            self.assertEqual(body["actions"][2]["Type"]["text"], "hello")

    def test_supports_all_layer_a_b_actions_and_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "job.yml"
            p.write_text(
                """
name: demo2
target:
  url: "https://example.com"
whitelist:
  domains: ["example.com"]
steps:
  - action: navigate
    url: "https://example.com"
  - action: listElements
  - action: getTitle
  - action: getUrl
  - action: getText
    selector: "h1"
  - action: getAttribute
    selector: "a#home"
    name: "href"
  - action: scroll
    x: 0
    y: 200
  - action: hover
    selector: "#nav"
  - action: click
    selector: "#ok"
  - action: type
    selector: "#q"
    value: "hi"
  - action: select
    selector: "#country"
    value: "US"
  - action: wait
    selector: "#ready"
    timeout: 1234
  - action: goBack
  - action: goForward
  - action: screenshot
    fullPage: true
  - action: waitForNavigation
    timeout: 2222
    waitUntil: networkidle
  - action: getLocalStorage
    key: "token"
  - action: screenshot
    clip: {x: 0, y: 10, width: 100, height: 50}
""",
                encoding="utf-8",
            )

            spec = load_job(p)
            body = to_plan_request(spec)

            actions = body["actions"]
            self.assertEqual(actions[0]["Open"]["url"], "https://example.com")
            self.assertEqual(actions[1], "ListElements")
            self.assertEqual(actions[2], "GetTitle")
            self.assertEqual(actions[3], "GetUrl")
            self.assertEqual(actions[4]["GetText"]["selector"], "h1")
            self.assertEqual(actions[5]["GetAttribute"]["name"], "href")
            self.assertEqual(actions[6]["Scroll"]["y"], 200)
            self.assertEqual(actions[7]["Hover"]["selector"], "#nav")
            self.assertEqual(actions[8]["Click"]["selector"], "#ok")
            self.assertEqual(actions[9]["Type"]["text"], "hi")
            self.assertEqual(actions[10]["Select"]["value"], "US")
            self.assertEqual(actions[11]["WaitForSelector"]["timeout_ms"], 1234)
            self.assertEqual(actions[12], "GoBack")
            self.assertEqual(actions[13], "GoForward")
            self.assertEqual(actions[14]["Screenshot"]["full_page"], True)
            self.assertEqual(actions[15]["WaitForNavigation"]["timeout_ms"], 2222)
            self.assertEqual(actions[15]["WaitForNavigation"]["wait_until"], "networkidle")
            self.assertEqual(actions[16]["GetLocalStorage"]["key"], "token")
            self.assertEqual(actions[17]["Screenshot"]["clip"]["y"], 10)
            self.assertEqual(actions[17]["Screenshot"]["clip"]["width"], 100)

    def test_get_attribute_requires_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "job.yml"
            p.write_text(
                """
target:
  url: "https://example.com"
steps:
  - action: get_attribute
    selector: "#x"
""",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                _ = load_job(p)

    def test_variables_and_on_error_policies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "job.yml"
            p.write_text(
                """
name: templated
variables:
  host: example.com
  q: hello
continue_on_error: false
target:
  url: "https://{{ host }}/search?q={{ q }}"
whitelist:
  domains: ["{{ host }}"]
steps:
  - action: navigate
    url: "https://{{ host }}/"
    timeout: 1000
  - action: get_cookies
  - action: click
    selector: "#missing"
    on_error: skip
  - action: click
    selector: "#maybe"
    on_error: "retry(2)"
""",
                encoding="utf-8",
            )

            spec = load_job(p)
            body = to_plan_request(spec)

            self.assertEqual(body["target_url"], "https://example.com/search?q=hello")
            self.assertEqual(body["continue_on_error"], False)
            self.assertEqual(body["whitelist"]["domains"], ["example.com"])

            actions = body["actions"]
            self.assertEqual(actions[0]["Open"]["url"], "https://example.com/")
            self.assertEqual(actions[0]["Open"]["timeout_ms"], 1000)
            self.assertEqual(actions[1], "GetCookies")
            self.assertEqual(actions[2]["on_error"], "skip")
            self.assertEqual(actions[2]["action"]["Click"]["selector"], "#missing")
            self.assertEqual(actions[3]["on_error"], {"retry": 2})
            self.assertEqual(actions[3]["action"]["Click"]["selector"], "#maybe")


if __name__ == "__main__":
    unittest.main()
