from datetime import timedelta
from pathlib import Path

from django.template import engines
from django.utils.timezone import now

from dojo.finding.helper import ACCEPTED_FINDINGS_QUERY
from dojo.models import (
    Dojo_User,
    Engagement,
    Finding,
    Notes,
    Product,
    Product_Type,
    Risk_Acceptance,
    Test,
    Test_Type,
    User,
    Vulnerability_Id,
)
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class TestPdfReportTextWrapping(DojoTestCase):

    """
    Tests that PDF report templates render long and pre-wrapped content
    within margins instead of overflowing.
    """

    fixtures = ["dojo_testdata.json"]

    LONG_URL = "https://app.example.com/assets/vendor-" + "a1b2c3d4" * 8 + ".js.map"

    # Content with an embedded <pre> tag, simulating imports (e.g. BugCrowd CSV)
    # that store HTML-wrapped text in finding fields.
    DESCRIPTION_WITH_PRE = (
        "<pre>\n"
        "An internal debug configuration file (debug-config-e7f3a901.json) is publicly "
        "accessible at the URL: " + LONG_URL + ". "
        "Debug configuration files can reveal internal service addresses, feature flags, "
        "and environment variables. Exposing such files can leak sensitive information "
        "about the application infrastructure, aiding attackers in lateral movement and "
        "facilitating exploitation of internal services.\n"
        "</pre>"
    )

    MITIGATION_WITH_PRE = (
        '<pre data-language="plain">\n'
        "Remove Debug Files From Public Directories: Ensure .json debug configuration "
        "files are not deployed to publicly accessible paths on the web server.\n"
        "Restrict Access: If debug configurations are required in staging environments, "
        "restrict access to authenticated admin users only via IP whitelisting.\n"
        "Environment-Specific Builds: Use separate build profiles for development and "
        "production to ensure debug artifacts are excluded from release bundles.\n"
        "Audit Build Artifacts: Regularly scan deployment artifacts for unintended "
        "inclusion of debug or configuration files.\n"
        "</pre>"
    )

    IMPACT_WITH_PRE = (
        '<pre data-language="plain">\n'
        "Information Disclosure: Attackers can discover internal microservice endpoints, "
        "feature flag states, and environment-specific configuration values.\n"
        "Lateral Movement: Revealed internal addresses may allow attackers to probe "
        "backend services that are not intended to be publicly reachable.\n"
        "Credential Exposure: If the debug configuration includes API keys or tokens "
        "left by developers, this could lead to unauthorized access.\n"
        "</pre>"
    )

    STEPS_WITH_PRE = (
        '<pre data-language="plain">\n'
        "Open a web browser.\n"
        "Navigate to the URL: " + LONG_URL + ".\n"
        "Observe that the configuration file is accessible and can be downloaded.\n"
        "Review the file contents for internal service addresses and environment variables.\n"
        "</pre>"
    )

    # Plain markdown content (no embedded <pre> tags) with a very long unbroken token
    DESCRIPTION_LONG_TOKEN = (
        "A session token was observed in the query string: "
        "token=" + "x" * 300 + " "
        "which exceeds normal length and may cause rendering issues in reports."
    )

    def setUp(self):
        super().setUp()
        self.user = User.objects.get(username="admin")
        self.product_type = Product_Type.objects.create(name="Report Test PT")
        self.product = Product.objects.create(
            name="Report Test Product",
            description="Product for report tests",
            prod_type=self.product_type,
        )
        self.engagement = Engagement.objects.create(
            name="Report Test Engagement",
            product=self.product,
            target_start=now(),
            target_end=now(),
        )
        self.test_type = Test_Type.objects.create(name="Report Test Scan")
        self.test_obj = Test.objects.create(
            engagement=self.engagement,
            test_type=self.test_type,
            title="Report Rendering Test",
            target_start=now(),
            target_end=now(),
        )
        self.django_engine = engines["django"]

    def _create_finding(self, **kwargs):
        defaults = {
            "title": "Debug Configuration File Exposed",
            "test": self.test_obj,
            "severity": "Medium",
            "description": self.DESCRIPTION_WITH_PRE,
            "mitigation": self.MITIGATION_WITH_PRE,
            "impact": self.IMPACT_WITH_PRE,
            "steps_to_reproduce": self.STEPS_WITH_PRE,
            "active": True,
            "verified": True,
            "reporter": self.user,
            "numerical_severity": "S2",
            "date": now().date(),
        }
        defaults.update(kwargs)
        return Finding.objects.create(**defaults)

    def _render_finding_report(self, findings):
        """Render finding_pdf_report.html with the given findings and return HTML."""
        template = self.django_engine.get_template("dojo/finding_pdf_report.html")
        context = {
            "report_name": "Finding Report",
            "findings": findings,
            "include_finding_notes": 0,
            "include_finding_images": 0,
            "include_executive_summary": 0,
            "include_table_of_contents": 0,
            "include_disclaimer": 0,
            "disclaimer": "",
            "user": self.user,
            "team_name": "Test Team",
            "title": "Finding Report",
            "host": "http://localhost:8080",
            "user_id": self.user.id,
        }
        return template.render(context)

    def test_no_nested_pre_tags_in_report(self):
        """
        Markdown-rendered fields should not produce nested <pre><pre> elements.

        When imported data already contains <pre> tags (common with BugCrowd CSV
        imports), the template wrapper must not add an additional <pre> layer.
        The outer wrapper should be a <div class="report-field">.
        """
        finding = self._create_finding()
        html = self._render_finding_report(Finding.objects.filter(pk=finding.pk))

        # The template should wrap markdown-rendered fields in div.report-field,
        # not in <pre> tags. We should not see <pre><pre> nesting.
        self.assertNotIn("<pre><pre>", html)
        self.assertNotIn("<pre><pre ", html)

        # The report-field wrapper should be present
        self.assertIn('class="report-field"', html)

    def test_report_field_contains_rendered_content(self):
        """Verify that finding content is actually rendered inside report-field divs."""
        finding = self._create_finding()
        html = self._render_finding_report(Finding.objects.filter(pk=finding.pk))

        # The description text should appear in the rendered output
        self.assertIn("debug-config-e7f3a901.json", html)
        self.assertIn("Debug configuration files can reveal", html)

        # Mitigation content should appear
        self.assertIn("Remove Debug Files From Public Directories", html)

    def test_report_finding_table_includes_vulnerability_ids(self):
        """Finding PDF reports should show vulnerability IDs in the finding table."""
        finding = self._create_finding()
        Vulnerability_Id.objects.create(finding=finding, vulnerability_id="CVE-2026-12345")

        html = self._render_finding_report(Finding.objects.filter(pk=finding.pk))

        self.assertIn("Vulnerability IDs", html)
        self.assertIn("CVE-2026-12345", html)

    def test_long_unbroken_string_in_report_field(self):
        """
        Fields with very long unbroken strings should render inside report-field
        divs that have overflow-wrap: break-word styling.
        """
        finding = self._create_finding(description=self.DESCRIPTION_LONG_TOKEN)
        html = self._render_finding_report(Finding.objects.filter(pk=finding.pk))

        # The long token should be present in the output
        self.assertIn("x" * 300, html)

        # It should be inside a report-field div, not a bare <pre>
        # Find the section containing our long token
        idx = html.index("x" * 300)
        # Walk backwards to find the nearest opening tag
        preceding = html[max(0, idx - 500):idx]
        self.assertIn("report-field", preceding)

    def test_report_base_css_has_overflow_wrap(self):
        """The report base template must include overflow-wrap for text wrapping."""
        template = self.django_engine.get_template("report_base.html")
        source = template.template.source

        self.assertIn("overflow-wrap: break-word", source)

    def test_report_base_css_styles_nested_pre(self):
        """
        The report base CSS must style .report-field pre to prevent
        nested <pre> elements from breaking out of margins.
        """
        template = self.django_engine.get_template("report_base.html")
        source = template.template.source

        self.assertIn(".report-field pre", source)
        self.assertIn("overflow-wrap: break-word", source)

    def test_raw_request_pre_tags_preserved(self):
        """
        Raw request/response <pre> tags should remain unchanged.

        Only markdown-rendered fields should use div.report-field wrappers.
        The raw_request class pre tags are for literal request/response data
        and should stay as <pre>.
        """
        template = self.django_engine.get_template("dojo/finding_pdf_report.html")
        source = template.template.source
        self.assertIn('class="raw_request"', source)
        # raw_request should still be inside <pre> tags
        self.assertIn('<pre class="raw_request">', source)


@versioned_fixtures
class TestEngagementReportRiskAcceptance(DojoTestCase):

    """
    Tests that the Engagement Security Report's "Risk Accepted Findings" section
    renders the full risk acceptance record for each accepted finding, so that
    customer-facing reports show that a vulnerability was reviewed and why it
    was accepted.
    """

    fixtures = ["dojo_testdata.json"]

    REASON = "Accepted because the application is protected by compensating controls."
    PUBLIC_NOTE = "Upgrade planned during next release cycle."
    PRIVATE_NOTE = "Internal only: vendor contract renegotiation still pending."

    def setUp(self):
        super().setUp()
        self.user = Dojo_User.objects.get(username="admin")
        self.product_type = Product_Type.objects.create(name="RA Report PT")
        self.product = Product.objects.create(
            name="RA Report Product",
            description="Product for risk acceptance report tests",
            prod_type=self.product_type,
        )
        self.engagement = Engagement.objects.create(
            name="RA Report Engagement",
            product=self.product,
            target_start=now(),
            target_end=now(),
        )
        self.test_type = Test_Type.objects.create(name="RA Report Scan")
        self.test_obj = Test.objects.create(
            engagement=self.engagement,
            test_type=self.test_type,
            title="RA Report Rendering Test",
            target_start=now(),
            target_end=now(),
        )
        self.django_engine = engines["django"]

    def _create_finding(self, title, severity="High", numerical_severity="S1", **kwargs):
        defaults = {
            "title": title,
            "test": self.test_obj,
            "severity": severity,
            "numerical_severity": numerical_severity,
            "description": "A vulnerable dependency was detected.",
            "active": False,
            "verified": True,
            "risk_accepted": True,
            "reporter": self.user,
            "date": now().date(),
        }
        defaults.update(kwargs)
        return Finding.objects.create(**defaults)

    def _create_risk_acceptance(self, findings, notes=None, **kwargs):
        defaults = {
            "name": "Q3 dependency acceptance",
            "owner": self.user,
            "decision": Risk_Acceptance.TREATMENT_ACCEPT,
            "decision_details": self.REASON,
            "accepted_by": "Security Team",
            "expiration_date": now() + timedelta(days=365),
        }
        defaults.update(kwargs)
        risk_acceptance = Risk_Acceptance.objects.create(**defaults)
        risk_acceptance.accepted_findings.set(findings)
        for note in notes or []:
            risk_acceptance.notes.add(note)
        self.engagement.risk_acceptance.add(risk_acceptance)
        return risk_acceptance

    def _render_engagement_report(self, findings=None):
        """Render engagement_pdf_report.html with a context mirroring generate_report()."""
        template = self.django_engine.get_template("dojo/engagement_pdf_report.html")
        if findings is None:
            findings = Finding.objects.filter(test__engagement=self.engagement)
        findings = findings.order_by("numerical_severity")
        context = {
            "product_type": None,
            "product": None,
            "engagement": self.engagement,
            "report_name": f"Engagement Report: {self.engagement}",
            "test": None,
            "endpoint": None,
            "endpoints": [],
            "findings": findings,
            "risk_accepted_findings": findings.filter(
                ACCEPTED_FINDINGS_QUERY, risk_acceptance__isnull=False,
            ).distinct().order_by("numerical_severity"),
            "include_finding_notes": 0,
            "include_finding_images": 0,
            "include_executive_summary": 0,
            "include_table_of_contents": 0,
            "include_disclaimer": 0,
            "disclaimer": "",
            "user": self.user,
            "team_name": "Test Team",
            "title": "Engagement Report",
            "user_id": self.user.id,
            "host": "http://localhost:8080",
            "host_view": False,
        }
        return template.render(context)

    def test_accepted_finding_shows_full_acceptance_details(self):
        """Scenario 1: an accepted finding renders every risk acceptance field."""
        finding = self._create_finding("CVE-2023-52428 com.nimbusds:nimbus-jose-jwt")
        note = Notes.objects.create(entry=self.PUBLIC_NOTE, author=self.user)
        risk_acceptance = self._create_risk_acceptance([finding], notes=[note])

        html = self._render_engagement_report()

        self.assertIn("Risk Accepted Findings", html)
        self.assertIn("CVE-2023-52428 com.nimbusds:nimbus-jose-jwt", html)

        # Every label required by the report spec is present.
        for label in (
            "Severity",
            "Date Discovered",
            "Risk Accepted",
            "Risk Acceptance Status",
            "Accepted By",
            "Accepted Date",
            "Expiration Date",
            "Risk Acceptance Reason",
            "Risk Acceptance Notes",
        ):
            self.assertIn(label, html)

        # And the values behind them.
        self.assertIn("Security Team", html)
        self.assertIn(self.REASON, html)
        self.assertIn(self.PUBLIC_NOTE, html)
        self.assertIn(risk_acceptance.created.strftime("%Y-%m-%d"), html)
        self.assertIn(risk_acceptance.expiration_date.strftime("%Y-%m-%d"), html)
        self.assertIn("Active", html)

    def test_accepted_by_falls_back_to_owner(self):
        """A blank accepted_by falls back to the acceptance owner's full name."""
        finding = self._create_finding("Finding without an explicit acceptor")
        self._create_risk_acceptance([finding], accepted_by=None)

        html = self._render_engagement_report()

        self.assertIn(self.user.get_full_name(), html)
        self.assertNotIn("Not recorded", html)

    def test_finding_without_risk_acceptance_is_unchanged(self):
        """Scenario 2: with no acceptances the section is omitted entirely."""
        finding = self._create_finding(
            "Unaccepted Finding",
            active=True,
            risk_accepted=False,
        )

        html = self._render_engagement_report()

        self.assertNotIn("Risk Accepted Findings", html)
        self.assertNotIn("Risk Acceptance Reason", html)
        # The finding still renders in the main findings list.
        self.assertIn(finding.title, html)

    def test_missing_expiration_date_renders_never(self):
        """Scenario 3: a null expiration date renders as "Never", not "None"."""
        finding = self._create_finding("Finding accepted without an expiry")
        self._create_risk_acceptance([finding], expiration_date=None)

        html = self._render_engagement_report()

        self.assertIn("Expiration Date", html)
        self.assertIn("Never", html)
        self.assertNotIn("None", html)

    def test_missing_reason_and_notes_render_placeholders(self):
        """Scenario 3 (cont.): empty reason and no notes degrade gracefully."""
        finding = self._create_finding("Finding accepted without a reason")
        self._create_risk_acceptance([finding], decision_details=None)

        html = self._render_engagement_report()

        self.assertIn("Not provided", html)
        self.assertIn("No notes recorded.", html)

    def test_multiple_accepted_findings_all_render(self):
        """Scenario 4: findings across several acceptances each get a block."""
        first = self._create_finding("First accepted finding")
        second = self._create_finding("Second accepted finding", severity="Medium", numerical_severity="S2")
        third = self._create_finding("Third accepted finding", severity="Low", numerical_severity="S3")

        self._create_risk_acceptance([first, second], name="Batch acceptance")
        self._create_risk_acceptance([third], name="Standalone acceptance", accepted_by="Platform Team")

        html = self._render_engagement_report()

        # Titles are normalised by titlecase on save, so assert on the stored value.
        for finding in (first, second, third):
            self.assertIn(finding.title, html)

        # One detail block per accepted finding.
        self.assertEqual(html.count("Risk Acceptance Reason"), 3)
        self.assertEqual(html.count("Accepted By"), 3)
        self.assertIn("Batch acceptance", html)
        self.assertIn("Standalone acceptance", html)
        self.assertIn("Platform Team", html)

    def test_private_notes_are_not_disclosed(self):
        """Private notes must stay out of a customer-facing report."""
        finding = self._create_finding("Finding with a private note")
        public = Notes.objects.create(entry=self.PUBLIC_NOTE, author=self.user)
        private = Notes.objects.create(entry=self.PRIVATE_NOTE, author=self.user, private=True)
        self._create_risk_acceptance([finding], notes=[public, private])

        html = self._render_engagement_report()

        self.assertIn(self.PUBLIC_NOTE, html)
        self.assertNotIn(self.PRIVATE_NOTE, html)

    def test_expired_acceptance_reports_expired_status(self):
        """An acceptance whose expiry has been handled reports as Expired."""
        finding = self._create_finding("Finding with an expired acceptance")
        self._create_risk_acceptance([finding], expiration_date_handled=now())

        html = self._render_engagement_report()

        self.assertIn("Risk Acceptance Status", html)
        self.assertIn("Expired", html)

    def test_section_is_hidden_when_filter_excludes_accepted_findings(self):
        """A "Risk Accepted: No" report filter must drop the whole section."""
        finding = self._create_finding("Finding excluded by the filter")
        self._create_risk_acceptance([finding])

        # Mirrors NOT_ACCEPTED_FINDINGS_QUERY, what "Risk Accepted: No" applies.
        filtered = Finding.objects.filter(test__engagement=self.engagement, risk_accepted=False)
        html = self._render_engagement_report(findings=filtered)

        self.assertNotIn("Risk Accepted Findings", html)
        self.assertNotIn("Risk Acceptance Reason", html)

    def test_section_only_lists_findings_left_by_the_filter(self):
        """Accepted findings filtered out must not reappear in the section."""
        kept = self._create_finding("Kept accepted finding", severity="High", numerical_severity="S1")
        dropped = self._create_finding("Dropped accepted finding", severity="Low", numerical_severity="S3")
        self._create_risk_acceptance([kept, dropped])

        # Mirrors a "Severity: High" report filter.
        filtered = Finding.objects.filter(test__engagement=self.engagement, severity="High")
        html = self._render_engagement_report(findings=filtered)

        self.assertIn(kept.title, html)
        self.assertNotIn(dropped.title, html)
        self.assertEqual(html.count("Risk Acceptance Reason"), 1)

    def test_accepted_finding_without_acceptance_record_is_skipped(self):
        """
        A simple risk acceptance sets risk_accepted without creating a record.

        Those findings have no details to report, so they must not produce an
        empty block.
        """
        self._create_finding("Simple risk accepted finding")

        html = self._render_engagement_report()

        self.assertNotIn("Risk Accepted Findings", html)

    def test_both_template_trees_stay_in_sync(self):
        """
        The Tailwind and Classic template trees each ship a copy of this report.

        Classic is the default UI, so a change applied to only one tree would
        silently ship a half-broken feature.
        """
        repo_root = Path(__file__).resolve().parent.parent
        sources = [
            (repo_root / "dojo" / tree / "dojo" / "engagement_pdf_report.html").read_text(encoding="utf-8")
            for tree in ("templates", "templates_classic")
        ]

        for source in sources:
            for label in ("Risk Acceptance Reason", "Risk Acceptance Notes", "Accepted By", "Expiration Date"):
                self.assertIn(label, source)


class TestReportTableOfContents(DojoTestCase):

    """
    Tests the report Table of Contents builder.

    Finding fields are markdown-rendered, so an advisory body containing
    "## Summary" produces a real <h2> inside the report. The old builder ran a
    regex over #contents.innerHTML and indexed every heading it found, which put
    advisory sections into the Table of Contents and corrupted its nesting. The
    builder now walks the DOM and skips anything inside .report-field.

    The builder itself is JavaScript, so these assert on template source. The
    rendered result has to be checked in a browser.
    """

    REPORT_NAMES = (
        "engagement", "test", "product", "product_type",
        "endpoint", "product_endpoint", "finding",
    )
    TREES = ("templates", "templates_classic")

    def setUp(self):
        super().setUp()
        self.repo_root = Path(__file__).resolve().parent.parent

    def _report_templates(self):
        for tree in self.TREES:
            for name in self.REPORT_NAMES:
                path = self.repo_root / "dojo" / tree / "dojo" / f"{name}_pdf_report.html"
                yield path, path.read_text(encoding="utf-8")

    def _base_templates(self):
        for tree in self.TREES:
            path = self.repo_root / "dojo" / tree / "report_base.html"
            yield path, path.read_text(encoding="utf-8")

    def test_every_report_skips_markdown_headings(self):
        """The skip rule must be present in all report templates, in both trees."""
        checked = 0
        for path, source in self._report_templates():
            self.assertIn('closest(".report-field")', source, f"missing skip rule in {path}")
            checked += 1
        self.assertEqual(checked, len(self.REPORT_NAMES) * len(self.TREES))

    def test_regex_builder_is_gone(self):
        """No report may still rebuild the ToC by rewriting innerHTML."""
        for path, source in self._report_templates():
            self.assertNotIn("innerHTML.replace(", source, f"regex builder still in {path}")

    def test_builder_walks_the_dom(self):
        """The replacement indexes headings via the DOM, not a string match."""
        for path, source in self._report_templates():
            self.assertIn('querySelectorAll("h1, h2, h3, h4, h5")', source, f"missing DOM walk in {path}")

    def test_no_debug_logging_left_in_reports(self):
        """test_pdf_report.html shipped a stray console.log; it must not come back."""
        for path, source in self._report_templates():
            self.assertNotIn("console.log(", source, f"debug logging in {path}")

    def test_severity_labels_still_rendered_in_toc(self):
        """Severity headings keep their coloured label instead of plain text."""
        for path, source in self._report_templates():
            self.assertIn('"<span class=\\"label severity severity-"', source, f"missing severity label in {path}")

    def test_report_base_downscales_markdown_headings(self):
        """Advisory headings must not render larger than the finding title."""
        for path, source in self._base_templates():
            self.assertIn(".report-field h1", source, f"missing heading CSS in {path}")
            self.assertIn(".report-field h6", source, f"missing heading CSS in {path}")

    def test_every_markdown_field_is_wrapped_for_skipping(self):
        """
        The skip rule keys off .report-field, so every markdown_render call has
        to sit inside one or its headings leak back into the ToC.
        """
        for path, source in self._report_templates():
            self.assertGreaterEqual(
                source.count("report-field"),
                source.count("markdown_render"),
                f"unwrapped markdown_render in {path}",
            )
