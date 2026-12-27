"""Static dashboard checks: rendered Jinja token replacement and JavaScript syntax."""
import re
import shutil
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "templates" / "index.html"
SECTION_TEMPLATE = ROOT / "templates" / "section.html"


class DashboardTemplateTests(unittest.TestCase):
    def test_dashboard_javascript_parses(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        scripts = re.findall(r"<script>(.*?)</script>", source, flags=re.S)
        self.assertEqual(len(scripts), 1)
        script = scripts[0].replace(
            "{{ 'true' if user and user.role == 'admin' else 'false' }}", "false"
        )
        node = shutil.which("node")
        self.assertIsNotNone(node, "Node.js is required for the CI JavaScript syntax check")
        result = subprocess.run(
            [node, "--check"],
            input=script,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)

    def test_dashboard_static_element_references_exist(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        declared_ids = set(re.findall(r'\bid="([^"]+)"', source))
        referenced_ids = set(re.findall(r"\$\('([^']+)'\)", source))
        missing = sorted(referenced_ids - declared_ids)
        self.assertEqual(missing, [], f"Dashboard references missing element IDs: {missing}")

    def test_standalone_section_javascript_parses(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        scripts = re.findall(r"<script>(.*?)</script>", source, flags=re.S)
        self.assertEqual(len(scripts), 1)
        script = scripts[0].replace("{{ page|tojson }}", '"devices"').replace(
            "{{ 'true' if user.role == 'admin' else 'false' }}", "false"
        )
        node = shutil.which("node")
        self.assertIsNotNone(node, "Node.js is required for the CI JavaScript syntax check")
        result = subprocess.run(
            [node, "--check"],
            input=script,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)

    def test_standalone_section_static_element_references_exist(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        declared_ids = set(re.findall(r'\\bid="([^"]+)"', source))
        referenced_ids = set(re.findall(r"document\\.getElementById\\('([^']+)'\\)", source))
        missing = sorted(referenced_ids - declared_ids)
        self.assertEqual(missing, [], f"Standalone page references missing element IDs: {missing}")


if __name__ == "__main__":
    unittest.main()
