"""Archiving keeps credentials, paths, backups and sync conflict protection intact."""
import contextlib
import copy
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import ai_vault as vault
import vault_health as health
import vault_sync as sync


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.file = self.home/'vault.json'
        self.data = {'g': {'one': {'A': {'value': 'private-fixture-alpha', 'status': 'invalid', 'description': 'first'}},
                           'two': {'B': {'value': 'private-fixture-beta', 'status': 'expired'}}},
                     'other': {'one': {'A': {'value': 'private-fixture-duplicate', 'status': 'ok'},
                                       'C': {'value': 'tiny', 'status': 'unknown'}}},
                     'bootstrap': {'one': {name: {'value': 'private-bootstrap-'+name} for name in health.BOOTSTRAP}}}
        self.file.write_text(json.dumps(self.data))

    def cli(self, *args, code=0):
        result = subprocess.run([sys.executable, str(Path(vault.__file__)), '--vault-home', str(self.home), *args],
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, code, result.stderr)
        if not args or args[0] != 'get':
            for _,_,_,entry in vault.iter_entries(self.data):
                self.assertNotIn(entry['value'], result.stdout + result.stderr)
        return result.stdout + result.stderr

    def read(self):
        return json.loads(self.file.read_text())

    def archived_paths(self):
        return {(g,s,n) for g,s,n,e in vault.iter_entries(self.read()) if e.get('archived')}

    def test_archive_filters_and_intersections(self):
        cases = [(('--group', 'g'), {('g','one','A'), ('g','two','B')}),
                 (('--service', 'one'), {('g','one','A'), ('other','one','A'), ('other','one','C')}),
                 (('A',), {('g','one','A'), ('other','one','A')}),
                 (('--group','g','--service','one','A'), {('g','one','A')})]
        for args, expected in cases:
            with self.subTest(args=args):
                self.file.write_text(json.dumps(self.data))
                out = self.cli('archive', *args, '--reason', 'retired')
                self.assertIn(f'Archived {len(expected)} entries', out)
                self.assertEqual(self.archived_paths(), expected)
                for g,s,n,e in vault.iter_entries(self.read()):
                    original = self.data[g][s][n]
                    if (g,s,n) in expected:
                        self.assertTrue(e['archived'])
                        self.assertEqual(datetime.fromisoformat(e['archived_at']).utcoffset(), timezone.utc.utcoffset(None))
                        self.assertEqual(e['archive_reason'], 'retired')
                        e = {k:v for k,v in e.items() if k not in {'archived','archived_at','archive_reason'}}
                    self.assertEqual(e, original)

    def test_no_filter_is_rejected_without_backup_or_write(self):
        before = self.file.read_bytes()
        for command in ('archive', 'unarchive'):
            self.assertIn('filter', self.cli(command, code=1))
            self.assertEqual(self.file.read_bytes(), before)
        self.assertFalse((self.home/'backups').exists())

    def test_list_modes_and_unarchive_backup_get(self):
        self.cli('archive', '--group', 'g')
        backups = list((self.home/'backups').glob('*.json'))
        self.assertEqual(len(backups), 1)
        self.assertEqual(json.loads(backups[0].read_text()), self.data)
        self.assertEqual(backups[0].stat().st_mode & 0o777, 0o600)
        out = self.cli('list', '--group', 'g')
        self.assertNotIn('first', out)
        self.assertIn('2 archived', out)
        self.assertIn('ai-vault list --archived', out)
        self.assertIn('ai-vault list --all', out)
        for flag in ('--archived', '--all'):
            out = self.cli('list', flag, '--group', 'g')
            self.assertIn('first', out)
            self.assertEqual(out.count('[archived]'), 2)
        self.cli('list', '--archived', '--all', code=2)
        self.assertEqual(self.cli('get', 'B').strip(), self.data['g']['two']['B']['value'])
        archived = self.read()
        self.assertIn('Unarchived 2 entries', self.cli('unarchive', '--group', 'g'))
        self.assertEqual(self.read(), self.data)
        self.assertIn(archived, [json.loads(p.read_text()) for p in (self.home/'backups').glob('*.json')])
        self.assertIn('first', self.cli('list', '--group', 'g'))
        self.assertNotIn('[archived]', self.cli('list', '--all'))
        self.assertNotIn('first', self.cli('list', '--archived'))

    def test_unarchive_by_service_and_key_cleans_stale_metadata(self):
        self.cli('archive', '--service', 'one', '--reason', 'old')
        self.cli('unarchive', 'A', '--group', 'g')
        self.assertEqual(self.read()['g']['one']['A'], self.data['g']['one']['A'])
        self.assertTrue(self.read()['other']['one']['A']['archived'])
        self.cli('unarchive', '--service', 'one')
        self.assertEqual(self.read(), self.data)
        data = self.read()
        data['g']['one']['A'].update(archived=False, archived_at='old', archive_reason='old')
        self.file.write_text(json.dumps(data))
        self.cli('unarchive', 'A')
        self.assertEqual(self.read(), self.data)

    def test_no_match_and_repeat_archive_are_noops(self):
        self.cli('archive', '--group', 'missing')
        self.assertFalse((self.home/'backups').exists())
        self.cli('archive', 'B')
        before = self.file.read_bytes()
        self.cli('archive', 'B')
        self.assertEqual(self.file.read_bytes(), before)
        self.assertEqual(len(list((self.home/'backups').glob('*.json'))), 1)
        self.cli('archive', '--group', 'bootstrap')
        self.assertEqual(self.file.read_bytes(), before)

    def test_truthy_archive_status_and_list_metadata_redaction(self):
        data = self.read()
        data['g']['one']['A'].update(archived='yes', description='contains private-fixture-beta and tiny')
        self.file.write_text(json.dumps(data))
        self.assertNotIn('contains', self.cli('list', '--group', 'g'))
        out = self.cli('list', '--all')
        self.assertIn('[archived]', out)
        self.assertIn('[redacted]', out)

    def test_backup_failure_prevents_write(self):
        before = self.file.read_bytes()
        with patch.object(vault, 'VAULT_DIR', str(self.home)), patch.object(vault, 'VAULT_FILE', str(self.file)), patch.object(health, 'backup', side_effect=OSError('failure')):
            with self.assertRaises(OSError):
                vault.cmd_archive(type('Args', (), {'group':'g', 'service':None, 'key':None, 'reason':None, 'cmd':'archive'})())
        self.assertEqual(self.file.read_bytes(), before)

    def test_check_and_prune_default_skip_and_explicit_opt_in(self):
        self.cli('archive', '--group', 'g')
        before = self.read()['g']
        probes = self.home/'probes.json'
        probes.write_text('[]')
        self.cli('check', '--group', 'g', '--probes', str(probes))
        self.assertEqual(self.read()['g'], before)
        self.assertNotIn('g/one/A', self.cli('prune'))
        self.cli('prune', '--yes', 'g/one/A', code=1)
        self.assertEqual(self.read()['g'], before)
        self.assertIn('g/one/A', self.cli('prune', '--include-archived'))
        self.cli('prune', '--include-archived', '--yes', 'g/one/A')
        self.assertNotIn('one', self.read()['g'])
        self.cli('check', '--include-archived', '--group', 'g', '--probes', str(probes))
        self.assertEqual(self.read()['g']['two']['B']['status'], 'unknown')
        self.assertTrue(self.read()['g']['two']['B']['archived'])

    def test_full_sync_upload_download_and_readback_preserve_archive(self):
        self.cli('archive', '--group', 'g', '--reason', 'retired')
        data = self.read()
        bootstrap = {sync.TOKEN_KEY: {'value':'fixture-device'},
                     sync.MASTER_KEY: {'value':sync.encode(bytes(range(32)))}}
        data['bootstrap']['one'] = bootstrap
        self.file.write_text(json.dumps(data))
        config = {'endpoint':'http://127.0.0.1:1234/functions/v1/vault-sync', 'allowed_groups':['g']}
        (self.home/'cloud-sync.json').write_text(json.dumps(config))
        records = sync.records_from(data, set(), ['g'])
        with patch.object(sync.Cloud, 'read', side_effect=[(0, {}), (1, records)]), patch.object(sync.Cloud, 'append', return_value=1) as append:
            self.assertTrue(sync.sync(self.home, True)['verified'])
            self.assertEqual(append.call_args.args[0], records)
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            target = sync.load_vault_module(home)
            target.save_vault({'bootstrap':{'one':bootstrap}})
            (home/'cloud-sync.json').write_text(json.dumps(config))
            with patch.object(sync.Cloud, 'read', return_value=(1, records)), patch.object(sync.Cloud, 'append') as append:
                preview = sync.sync(home)
                self.assertEqual(preview['delete_local'], 0)
                self.assertEqual(preview['add_local'], 2)
                self.assertEqual(sync.records_from(target.load_vault(), set(), ['g']), {})
                self.assertTrue(sync.sync(home, True)['verified'])
                append.assert_not_called()
            self.assertEqual(sync.records_from(target.load_vault(), set(), ['g']), records)
            self.assertTrue(list((home/'backups').glob('*.json')))

    def test_sync_preserves_archive_metadata_and_conflict_protection(self):
        self.cli('archive', '--group', 'g', '--reason', 'retired')
        records = sync.records_from(self.read(), set(), ['g'])
        snapshot = {'format':2, 'scope':['g'], 'records':records}
        records = sync.validate_records(sync.unseal(sync.seal(snapshot, bytes(range(32))), bytes(range(32))), set(), ['g'])
        stale_checks = copy.deepcopy(records)
        for r in stale_checks.values():
            r['entry'].update(status='unknown', last_checked='2026-01-01T00:00:00+00:00')
        merged = sync.merge_records(records, stale_checks)[0]
        for n in records:
            for field in ('archived', 'archived_at', 'archive_reason', 'value'):
                self.assertEqual(merged[n]['entry'][field], records[n]['entry'][field])
        self.assertEqual(sync.merge_records({}, records)[0], records)
        self.assertEqual(sync.merge_records(records, {})[0], records)
        with tempfile.TemporaryDirectory() as tmp:
            target = sync.load_vault_module(Path(tmp))
            target.save_vault({})
            sync.add_records(target, merged)
            self.assertEqual(sync.records_from(target.load_vault(), set(), ['g']), merged)
        active = sync.records_from(self.data, set(), ['g'])
        before = copy.deepcopy((active, records))
        with self.assertRaises(sync.SyncError):
            sync.merge_records(active, records)
        self.assertEqual((active, records), before)


if __name__ == '__main__':
    unittest.main()
