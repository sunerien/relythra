import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNTIME_ID = '11111111-1111-4111-8111-111111111111'
SLOW_ID = '22222222-2222-4222-8222-222222222222'
PRIOR_ID = '33333333-3333-4333-8333-333333333333'


class DemoSmokeScenarioTests(unittest.TestCase):
    def run_smoke(self, scenario, fail_mode='', persisted=False, browser=False):
        with tempfile.TemporaryDirectory(prefix='relythra-scenario-test-') as directory:
            root = Path(directory)
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            trace = root / 'trace.jsonl'
            driver = bin_dir / 'driver'
            driver.write_text(f'#!{sys.executable}\n' + '''
import json, os, sys, uuid
import stat
from pathlib import Path
command = Path(sys.argv[0]).name
args = sys.argv[1:]
record = {'command': command, 'args': args}
if command == 'docker' and 'config' in args:
    alerting_dir = os.environ.get('DEMO_GRAFANA_ALERTING_DIR', '')
    record['grafana_alerting_dir'] = alerting_dir
    if alerting_dir:
        source = Path(alerting_dir) / 'demo.yaml'
        if source.exists():
            record['rendered_alerting'] = source.read_text()
            record['grafana_alerting_mode'] = stat.S_IMODE(Path(alerting_dir).stat().st_mode)
if command == 'docker' and 'psql' in args and '-Atc' not in args and '-c' not in args:
    record['sql'] = sys.stdin.read()
with open(os.environ['TRACE'], 'a') as output:
    output.write(json.dumps(record) + '\\n')
if command == 'git' and args[0] == 'rev-parse':
    print('a' * 40)
elif command == 'node':
    if os.environ['FAIL_MODE'] == 'browser':
        sys.exit(31)
    if os.environ['FAIL_MODE'] != 'missing-png':
        Path(args[1]).mkdir(parents=True)
        (Path(args[1]) / 'slow-sql.png').write_bytes(b'png')
elif command == 'python3':
    if len(args) > 1 and args[0] == '-c' and 'uuid.uuid4' in args[1]:
        print(uuid.uuid4())
        sys.exit(0)
    mode = args[1] if len(args) > 1 else ''
    if mode == os.environ['FAIL_MODE']:
        sys.exit(29)
    if mode == 'wait-slow-sql-alert':
        print(os.environ['SLOW_ID'])
    elif mode == 'register-deployment':
        print('{}')
elif command == 'docker':
    text = ' '.join(args)
    if 'config --format json' in text:
        print('{}')
    elif 'psql' in args:
        if 'FROM investigations i' in record.get('sql', ''):
            print(os.environ['PRIOR_ID'])
        elif 'FROM alert_deliveries' in text:
            print(os.environ['RUNTIME_ID'])
        elif 'demo_reader' not in text and '-Atc' in args:
            print(os.environ['SLOW_ID'])
        elif 'RETURNING id' in record.get('sql', ''):
            print(os.environ['SLOW_ID'])
    elif 'internal/test/memory-growth' in text:
        calls = [json.loads(line) for line in Path(os.environ['TRACE']).read_text().splitlines()]
        count = sum(item['command'] == 'docker' and 'internal/test/memory-growth' in ' '.join(item['args']) for item in calls)
        if count == 9:
            sys.exit(1)
    elif 'awk' in args:
        print('472' if 'grafana' in args else '10001')
    elif 'stat' in args:
        print('440:10001:10001')
''')
            driver.chmod(0o755)
            for name in ('git', 'docker', 'python3', 'sleep', 'node'):
                (bin_dir / name).symlink_to(driver)
            environment = os.environ.copy()
            environment.update({
                'PATH': str(bin_dir) + os.pathsep + environment['PATH'],
                'TMPDIR': directory, 'TRACE': str(trace), 'FAIL_MODE': fail_mode,
                'RUNTIME_ID': RUNTIME_ID, 'SLOW_ID': SLOW_ID, 'PRIOR_ID': PRIOR_ID,
                'RELYTHRA_DEMO_SMOKE_SCENARIO': scenario,
                'RELYTHRA_DEMO_ARTIFACT_DIR': str(root / 'artifacts'),
                'RELYTHRA_DEMO_BROWSER': 'true' if browser else 'false',
                'RELYTHRA_DEMO_SMOKE_REUSE': 'false',
                'RELYTHRA_DEMO_SMOKE_EXPECT_PERSISTED': 'false',
            })
            environment.pop('RELYTHRA_DEMO_SMOKE_PROJECT_NAME', None)
            environment.pop('RELYTHRA_DEMO_SMOKE_SECRET_DIR', None)
            if persisted:
                secret_dir = root / 'relythra-demo-repeat.test'
                secret_dir.mkdir()
                for name in ('postgres_password', 'management_token', 'demo_owner_password',
                             'demo_reader_password', 'observability_token',
                             'grafana_admin_password', 'grafana_webhook_secret'):
                    (secret_dir / name).write_text('fixture-secret')
                environment.update({
                    'RELYTHRA_DEMO_SMOKE_REUSE': 'true',
                    'RELYTHRA_DEMO_SMOKE_EXPECT_PERSISTED': 'true',
                    'RELYTHRA_DEMO_SMOKE_PROJECT_NAME': 'relythra-demo-smoke-reuse-test',
                    'RELYTHRA_DEMO_SMOKE_SECRET_DIR': str(secret_dir),
                })
            result = subprocess.run(['bash', str(ROOT / 'scripts/demo-smoke.sh')],
                                    env=environment, capture_output=True, text=True, timeout=20)
            records = [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []
            return result, records

    def test_each_scenario_runs_its_assertions_and_common_checks(self):
        for scenario in ('all', 'runtime', 'slow-sql'):
            with self.subTest(scenario=scenario):
                result, records = self.run_smoke(scenario)
                self.assertEqual(result.returncode, 0, result.stderr)
                python_calls = [item['args'] for item in records if item['command'] == 'python3']
                modes = [args[1] for args in python_calls if args[0].endswith('demo-assert.py')]
                self.assertEqual('runtime-memory-baseline' in modes, scenario in ('all', 'runtime'))
                self.assertEqual('slow-sql-diagnosis' in modes, scenario in ('all', 'slow-sql'))
                checks = [mode for mode in modes if mode in ('dependency-down', 'recovered')]
                self.assertEqual(checks, ['dependency-down', 'recovered'] * 2)
                if scenario == 'runtime':
                    last_recovery = len(modes) - 1 - modes[::-1].index('recovered')
                    self.assertLess(last_recovery, modes.index('runtime-memory-baseline'))
                else:
                    self.assertLess(modes.index('slow-sql-recovered'), modes.index('dependency-down'))
                self.assertEqual(modes[-1], 'healthy')
                reports = [args for args in python_calls if args[0].endswith('demo_report.py')]
                self.assertEqual(len(reports), 1)
                self.assertIn('--scenario', reports[0])
                self.assertEqual(reports[0][-1], scenario)
                self.assertEqual(reports[0][7], RUNTIME_ID if scenario != 'slow-sql' else '')
                self.assertEqual(reports[0][8], SLOW_ID if scenario != 'runtime' else '')
                config = next(item for item in records if item['command'] == 'docker' and 'config' in item['args'])
                rendered = config['rendered_alerting']
                run_ids = re.findall(r'smoke_run_id: ([0-9a-f-]{36})', rendered)
                self.assertEqual(len(run_ids), 1)
                self.assertRegex(run_ids[0], r'^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$')
                self.assertNotEqual(run_ids[0], '00000000-0000-0000-0000-000000000000')
                self.assertTrue(config['grafana_alerting_dir'])
                self.assertTrue(config['grafana_alerting_dir'].endswith('/grafana-alerting'))
                self.assertEqual(config['grafana_alerting_mode'], 0o755)
                self.assertTrue(any(item['command'] == 'docker' and 'down' in item['args'] for item in records))

    def test_browser_uses_current_report_before_cleanup_and_fails_closed(self):
        for failure, expected in [('', 0), ('browser', 31), ('missing-png', 1)]:
            with self.subTest(failure=failure):
                result, records = self.run_smoke('slow-sql', fail_mode=failure, browser=True)
                self.assertEqual(result.returncode, expected, result.stderr)
                report = next(i for i, r in enumerate(records) if 'scripts/demo_report.py' in r['args'])
                browser = next(i for i, r in enumerate(records) if r['command'] == 'node')
                down = next(i for i, r in enumerate(records) if 'down' in r['args'])
                self.assertLess(report, browser)
                self.assertLess(browser, down)
                self.assertEqual(records[browser]['args'],
                                 ['web/browser/slowSql.ts', records[report]['args'][2], SLOW_ID])
                diagnostics = [r['args'] for r in records if 'scripts/demo_artifacts.py' in r['args']]
                self.assertEqual(len(diagnostics), int(bool(failure)))
                if failure:
                    self.assertEqual(diagnostics[0][-2:], [str(expected), SLOW_ID])

    def test_browser_rejects_runtime_before_launch(self):
        result, records = self.run_smoke('runtime', browser=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(records, [])

    def test_failed_runtime_recovery_aborts_before_memory_injection(self):
        result, records = self.run_smoke('runtime', fail_mode='recovered', persisted=True)
        self.assertEqual(result.returncode, 29, result.stderr)
        self.assertFalse(any('internal/test/memory-growth' in ' '.join(r['args']) for r in records))
        self.assertTrue(any(r['command'] == 'docker' and 'down' in r['args'] for r in records))
        self.assertFalse(any('scripts/demo_report.py' in r['args'] for r in records))

    def test_repeated_smoke_runs_use_distinct_grafana_alert_identities(self):
        first, first_records = self.run_smoke('slow-sql')
        second, second_records = self.run_smoke('slow-sql', persisted=True)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        rendered = []
        for records in (first_records, second_records):
            config = next(item for item in records if item['command'] == 'docker' and 'config' in item['args'])
            rendered.append(config['rendered_alerting'])
        ids = [re.search(r'smoke_run_id: ([0-9a-f-]{36})', text).group(1) for text in rendered]
        self.assertNotEqual(ids[0], ids[1])

    def test_invalid_scenario_rejected_before_external_commands(self):
        result, records = self.run_smoke('unknown')
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(records, [])

    def test_scenario_failure_preserves_status_and_cleans_up(self):
        for scenario, mode in [('runtime', 'runtime-evidence'), ('slow-sql', 'slow-sql-diagnosis')]:
            with self.subTest(scenario=scenario):
                result, records = self.run_smoke(scenario, fail_mode=mode)
                self.assertEqual(result.returncode, 29, result.stderr)
                self.assertFalse(any(item['args'][0].endswith('demo_report.py') for item in records if item['command'] == 'python3'))
                self.assertTrue(any(item['command'] == 'docker' and 'down' in item['args'] for item in records))

    def test_persistence_checks_require_scenario_sources_and_completed_history(self):
        for scenario, expected_count in [('runtime', '3'), ('slow-sql', '5'), ('all', '5')]:
            with self.subTest(scenario=scenario):
                result, records = self.run_smoke(scenario, persisted=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                queries = [item['sql'] for item in records if 'FROM investigations i' in item.get('sql', '')]
                self.assertEqual(len(queries), 1)
                query = queries[0]
                self.assertIn("j.status = 'COMPLETED'", query)
                self.assertIn("a.status = 'RESOLVED'", query)
                self.assertIn('= ' + expected_count, query)
                self.assertIn(">= 8", query)
                self.assertEqual("'DEPLOYMENT'" in query, scenario != 'runtime')


if __name__ == '__main__':
    unittest.main()
