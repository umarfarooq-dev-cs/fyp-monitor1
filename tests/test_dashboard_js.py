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

    def test_graph_skips_missing_metric_values_instead_of_plotting_zero(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        # API history intentionally returns null availability for raw minute
        # samples. JavaScript Number(null) is 0, so nulls must be filtered
        # before conversion and skipped again while drawing each series.
        self.assertIn("v!==null&&v!==undefined&&v!==''", source)
        self.assertIn("raw===null||raw===undefined||raw===''", source)

    def test_vlan_health_excludes_inactive_endpoints_and_cards_use_friendly_status(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("d.is_active!==false && Number(d.vlan_id)===v", source)
        self.assertIn("const state=friendlyStatus(d.display_status);", source)
        self.assertNotIn("const state=up?'ONLINE':fault?'FAULT'", source)

    def test_topology_vlan_controls_are_keyboard_accessible(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        for vlan in (10, 20, 30, 40):
            marker = 'class="topo-node vlan v' + str(vlan) + '" role="button" tabindex="0"'
            self.assertIn(marker, source)
            self.assertIn("filterVlan(" + str(vlan) + ")", source)
        self.assertIn(".topo-node.vlan:focus-visible", source)

    def test_performance_chart_uses_separate_percent_and_latency_axes(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("percent+'%'", source)
        self.assertIn("latencyMax.toFixed", source)
        self.assertIn("right axis", source)
        self.assertIn("toLocaleString", source)

    def test_dashboard_log_status_and_scan_feedback_use_api_labels(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("friendlyStatus(r.icmp_status)", source)
        self.assertNotIn("(r.icmp_status?'UP':'DOWN')", source)
        self.assertIn("result.message||'The monitoring scan completed.'", source)
        self.assertNotIn("result.stdout", source)

    def test_dashboard_static_element_references_exist(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        declared_ids = set(re.findall(r'\bid="([^"]+)"', source))
        referenced_ids = set(re.findall(r"getElementById\('([^']+)'", source))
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
        declared_ids = set(re.findall(r'\bid="([^"]+)"', source))
        referenced_ids = set(re.findall(r"getElementById\('([^']+)'", source))
        missing = sorted(referenced_ids - declared_ids)
        self.assertEqual(missing, [], f"Standalone page references missing element IDs: {missing}")

    def test_section_error_rows_match_their_table_column_count(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("table.querySelectorAll('thead th').length", source)
        self.assertIn('id="serviceRows"', source)
        self.assertIn('colspan="8"', source)
        self.assertIn("<th>Result details</th>", source)

    def test_settings_page_describes_browser_refresh_scope_accurately(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("Auto-refresh set to '+value+' seconds.", source)
        self.assertNotIn("Dashboard and analytics will use", source)


    def test_reports_display_ground_truth_metrics_and_confusion_matrix(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        for element_id in (
            "reportPrecision", "reportRecall", "reportF1", "reportAccuracy",
            "reportTP", "reportFP", "reportTN", "reportFN",
            "reportAvailability", "reportLatency", "reportPacketLoss", "resolvedFaults",
            "reportEvaluationSummary",
        ):
            self.assertIn('id="' + element_id + '"', source)
        self.assertIn("api('/api/stats')", source)
        self.assertIn("api('/api/graph?range='+encodeURIComponent(range))", source)
        self.assertIn('id="reportGraphMeta"', source)
        self.assertIn("Samples in selected period:", source)
        self.assertIn("Metrics are not estimated when no test data exists.", source)


    def test_report_history_table_uses_five_column_empty_and_error_rows(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn('id="graphRows"><tr><td colspan="5">Loading history', source)
        self.assertIn("History could not be loaded: '+esc(e.message)", source)
        self.assertIn("No samples recorded for this period.</td></tr>", source)

    def test_dashboard_and_standalone_sidebar_share_all_primary_destinations(self):
        dashboard = TEMPLATE.read_text(encoding="utf-8")
        section = SECTION_TEMPLATE.read_text(encoding="utf-8")
        expected_routes = (
            ('href="/devices"', "url_for('devices_page')"),
            ('href="/faults"', "url_for('faults_page')"),
            ('href="/reports"', "url_for('reports_page')"),
            ('href="/logs"', "url_for('logs_page')"),
            ('href="/evaluation"', "url_for('evaluation_page')"),
            ('href="/services"', "url_for('services_page')"),
            ('href="/settings"', "url_for('settings_page')"),
            ('href="/logout"', "url_for('logout')"),
        )
        for dashboard_route, section_route in expected_routes:
            self.assertIn(dashboard_route, dashboard, f"Dashboard navigation missing {dashboard_route}")
            self.assertIn(section_route, section, f"Standalone navigation missing {section_route}")
        self.assertIn("Service Checks", dashboard)
        self.assertIn("Service Checks", section)
        self.assertIn("Network Map", dashboard)
        self.assertIn("Network Map", section)
        self.assertIn("Analytics", dashboard)
        self.assertIn("Analytics", section)

    def test_dashboard_summary_modals_are_human_readable(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("Network Topology Summary", source)
        self.assertIn("ACTIVE DEVICE INVENTORY", source)
        self.assertIn("Active Faults — Diagnosis Summary", source)
        self.assertNotIn("JSON.stringify(currentFaults", source)
        self.assertNotIn("JSON.stringify(d,null,2)", source)

    def test_dashboard_distinguishes_confirming_and_degraded_device_states(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("confirming=d.display_status==='CONFIRMING'", source)
        self.assertIn("degraded=d.display_status==='DEGRADED'", source)
        self.assertIn("const state=friendlyStatus(d.display_status);", source)
        self.assertNotIn("confirming?'CONFIRMING'", source)
        self.assertNotIn("degraded?'DEGRADED'", source)
        self.assertIn("overview.confirming", source)
        self.assertIn("overview.degraded", source)

    def test_dashboard_shows_ground_truth_evaluation_metrics_without_fabrication(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        for element in (
            'id="dashboardPrecision"', 'id="dashboardRecall"',
            'id="dashboardF1"', 'id="dashboardAccuracy"',
            'id="dashboardTP"', 'id="dashboardFP"',
            'id="dashboardTN"', 'id="dashboardFN"',
        ):
            self.assertIn(element, source)
        self.assertIn("getJSON('/api/stats')", source)
        self.assertIn("Not enough ground-truth test data. Metrics are not estimated or hardcoded.", source)
        self.assertIn('href="/evaluation"', source)

    def test_reports_page_renders_interactive_performance_chart_and_metadata(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn('id="reportChart"', source)
        self.assertIn("function drawReportChart(points)", source)
        self.assertIn("drawReportChart(points)", source)
        self.assertIn("Samples in selected period:", source)
        self.assertIn("Last sample:", source)
        self.assertIn("Updated:", source)
        self.assertIn("data-range=\"7d\"", source)

    def test_device_management_explains_safe_delete_and_preserved_history(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("deleteDevice(", source)
        self.assertIn("Permanently delete this custom device?", source)
        self.assertIn("Devices with history must be deactivated.", source)
        self.assertIn("d.can_delete", source)

    def test_vlan_cards_label_endpoint_counts_separately_from_infrastructure(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("const endpointLabel=v===40?'Server endpoints':'PCs'", source)
        self.assertIn("${endpointLabel} online: ${online}/${group.length}", source)
        self.assertIn('role="button" tabindex="0"', source)
        self.assertIn("filterVlan(${v})", source)

    def test_network_map_shows_live_router_and_core_switch_states(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn('id="topoRouter"', source)
        self.assertIn('id="topoCoreSwitch"', source)
        self.assertIn("function updateTopologyNodes(devices)", source)
        self.assertIn("node.classList.add(state)", source)
        self.assertIn("legendWarning", source)
        self.assertIn("Status: waiting", source)

    def test_auto_refresh_feedback_is_short_and_clear(self):
        dashboard = TEMPLATE.read_text(encoding="utf-8")
        section = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("Auto-refresh set to '+seconds+' seconds.", dashboard)
        self.assertIn("Auto-refresh set to 30 seconds.", dashboard)
        self.assertIn("Auto-refresh set to '+value+' seconds.", section)
        self.assertIn("Auto-refresh set to 30 seconds.", section)

    def test_last_checked_uses_consistent_utc_date_and_time(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("checkedAt.getUTCFullYear()", source)
        self.assertIn("getUTCHours()", source)
        self.assertIn("' UTC'", source)
        self.assertIn("Last Checked:", source)

    def test_dashboard_does_not_show_zero_health_before_first_poll(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("hasMonitoringData=Boolean(overview.last_updated)", source)
        self.assertIn("Awaiting first server poll", source)
        self.assertIn("Awaiting Monitoring Data", source)
        self.assertIn("health===null?'—'", source)

    def test_health_banner_uses_clear_severity_labels_and_counts(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("Critical Network Fault Detected", source)
        self.assertIn("Network Needs Attention", source)
        self.assertIn("Network is Healthy", source)
        self.assertIn("const stateCounts=[online+' online',confirming+' confirming',degraded+' degraded',offline+' offline']", source)
        self.assertIn("infraDown=", source)
        self.assertIn("pcDown=", source)

    def test_topology_device_detail_interaction_is_present(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("showTopologyDevice", source)
        self.assertIn("Main Router Details", source)
        self.assertIn("Core Switch Details", source)
        section_source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("sectionServerPoll", section_source)
        self.assertIn("loadSectionSettings", section_source)


    def test_health_banner_reserves_critical_for_infrastructure_and_vlan_faults(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("infrastructureFaultRules=new Set(['R02','R06','R07','R09','R10','R11','R12','R13'])", source)
        self.assertIn("confirming>0||degraded>0||offline>0||unknown>0||faults.length>0", source)
        self.assertNotIn("faults.some(f=>String(f.severity).toLowerCase()==='critical')", source)
    def test_standalone_pages_show_last_successful_server_check(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn('id="sectionLastChecked"', source)
        self.assertIn("api('/api/overview')", source)
        self.assertIn("No monitoring data yet", source)
        self.assertIn("min ago", source)
        self.assertIn("setInterval(loadSectionLastChecked,30000)", source)

    def test_report_analytics_uses_saved_browser_refresh_interval(self):
        source = (ROOT / "templates" / "section.html").read_text(encoding="utf-8")
        self.assertIn("function browserRefreshSeconds()",source)
        self.assertIn("activeReportRange=range",source)
        self.assertIn("api('/api/graph?range='+encodeURIComponent(range))",source)
        self.assertIn("loadReport(b.dataset.range);loadGraph(b.dataset.range);",source)
        self.assertIn("setInterval(()=>{loadReport(activeReportRange);loadGraph(activeReportRange);},browserRefreshSeconds()*1000)",source)

    def test_only_rule_specific_icmp_faults_offer_manual_resolution(self):
        dashboard = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")
        section = (ROOT / "templates" / "section.html").read_text(encoding="utf-8")
        self.assertIn("['R01','R02'].includes(String(f.rule_id||'').toUpperCase())",dashboard)
        self.assertIn("Automatic recovery",dashboard)
        self.assertIn("fault.rule_id in ['R01','R02']",section)
        self.assertIn("Recovery is verified automatically by the rule engine.",section)
        self.assertIn("This diagnosis is cleared automatically", (ROOT / "app.py").read_text(encoding="utf-8"))

    def test_acknowledged_fault_hides_acknowledge_action_on_dashboard(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("String(f.status||\"\").toLowerCase()==='acknowledged'", source)
        self.assertIn("Acknowledge</button>", source)

    def test_acknowledged_fault_hides_acknowledge_action_on_faults_page(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("String(f.status||'').toLowerCase()!=='acknowledged'", source)
        self.assertIn("Acknowledge</button>", source)
    def test_dashboard_device_details_and_log_statuses_are_human_readable(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("function friendlyDeviceType(value)", source)
        self.assertIn("'Type: '+friendlyDeviceType(d.device_type)", source)
        self.assertIn("'Status: '+friendlyStatus(d.status)", source)
        self.assertIn("friendlyStatus(r.icmp_status)", source)
        self.assertNotIn("'Type: '+(d.device_type||'—')", source)
        self.assertNotIn("'Status: '+(d.status||'UNKNOWN')", source)

    def test_dashboard_logs_pagination_matches_backend_page_size(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("64 per page", source)
        self.assertNotIn("20 per page", source)

    def test_standalone_logs_translate_raw_icmp_status_codes(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("const friendlyStatus=", source)
        self.assertIn("c.key==='icmp_status'?friendlyStatus(x[c.key]):x[c.key]", source)

    def test_dashboard_device_cards_are_keyboard_and_pointer_activatable(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn('class="device device-clickable" role="button" tabindex="0"', source)
        self.assertIn("card.addEventListener('click',openDetails)", source)
        self.assertIn("card.addEventListener('keydown'", source)
        self.assertIn("showTopologyDevice(card.dataset.deviceName", source)


    def test_settings_save_and_reset_update_browser_preference(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        save_match = re.search(r"function saveBrowserSettings\(\)\s*\{.*?\n\s*\}", source, flags=re.S)
        reset_match = re.search(r"function resetBrowserSettings\(\)\s*\{.*?\n\s*\}", source, flags=re.S)
        self.assertIsNotNone(save_match, "Settings save handler is missing")
        self.assertIsNotNone(reset_match, "Settings reset handler is missing")
        harness = r"""
const elements = {
  settingsBrowserRefresh: {value: '60'},
  settingsBrowserCurrent: {textContent: ''},
  settingsMessage: {textContent: ''}
};
global.document = {getElementById: id => elements[id]};
const values = new Map();
global.localStorage = {
  setItem: (key, value) => values.set(key, String(value)),
  getItem: key => values.has(key) ? values.get(key) : null,
  removeItem: key => values.delete(key)
};
""" + save_match.group(0) + "\n" + reset_match.group(0) + r"""
saveBrowserSettings();
if (localStorage.getItem('fypDashboardRefreshSeconds') !== '60') {
  throw new Error('Save did not persist the selected refresh interval');
}
if (elements.settingsBrowserCurrent.textContent !== '60 sec') {
  throw new Error('Save did not update the displayed preference');
}
resetBrowserSettings();
if (localStorage.getItem('fypDashboardRefreshSeconds') !== null) {
  throw new Error('Reset did not remove the saved preference');
}
if (elements.settingsBrowserRefresh.value !== '30' ||
    elements.settingsBrowserCurrent.textContent !== '30 sec') {
  throw new Error('Reset did not restore the 30-second default');
}
"""
        result = subprocess.run(
            [shutil.which("node"), "-e", harness],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)

    def test_device_inventory_displays_vlan_derived_gateway_and_enabled_state(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn('id="deviceGateway"', source)
        self.assertIn("function updateDeviceGateway()", source)
        self.assertIn("192.168.${vlan}.1", source)
        self.assertIn("<th>Gateway</th>", source)
        self.assertIn("esc(d.gateway_ip||'—')", source)
        self.assertIn("d.is_active?d.status_label:'Inactive'", source)
        self.assertIn("d.is_active?d.display_status_label:'Monitoring paused'", source)
        self.assertIn("addEventListener('change',updateDeviceGateway)", source)

    def test_dashboard_and_section_pages_share_the_same_navigation(self):
        dashboard = TEMPLATE.read_text(encoding="utf-8")
        section = SECTION_TEMPLATE.read_text(encoding="utf-8")
        def labels(source):
            match = re.search(r'<nav class="nav">(.*?)</nav>', source, flags=re.S)
            self.assertIsNotNone(match, "Primary sidebar navigation is missing")
            anchors = re.findall(r'<a\b[^>]*>(.*?)</a>', match.group(1), flags=re.S)
            result = []
            for anchor in anchors:
                text = re.sub(r'<span\b[^>]*>.*?</span>', ' ', anchor, flags=re.S)
                text = re.sub(r'<[^>]+>', ' ', text)
                text = re.sub(r'\s+', ' ', text).strip()
                result.append(text)
            return result
        expected = ["Dashboard", "Network Map", "Devices", "Faults", "Reports", "Logs", "Evaluation", "Analytics", "Service Checks", "Settings", "Logout"]
        self.assertEqual(labels(dashboard), expected)
        self.assertEqual(labels(section), expected)
        self.assertIn("@media(max-width:1100px)", dashboard)
        self.assertIn("@media(max-width:850px)", section)


    def test_service_check_history_auto_refreshes_without_triggering_a_scan(self):
        source = SECTION_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("if(PAGE==='services'){loadServiceChecks();setInterval(loadServiceChecks,120000);}", source)
        self.assertIn("api('/api/service-checks')", source)


if __name__ == "__main__":
    unittest.main()
