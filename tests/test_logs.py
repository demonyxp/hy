"""独立日志容量策略、升级状态保持和失败回滚。"""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from test_hy import hy


class LogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.units = self.root/'system'
        self.units.mkdir()
        self.patcher = patch.object(hy, 'UNIT_DIR', self.units)
        self.patcher.start()
        for name in (hy.SERVICE, hy.VLESS_SERVICE):
            (self.units/name).write_text('# '+hy.MARKER+'\n[Service]\nExecStart=/bin/sleep infinity\n')

    def tearDown(self):
        self.patcher.stop()
        self.tmp.cleanup()

    def test_50m_policy_is_shared_and_never_changes_global_journal(self):
        global_config = self.root/'journald.conf'
        global_config.write_text('sentinel')
        hy.prepare_logs([hy.SERVICE, hy.VLESS_SERVICE])
        config = next(iter(hy.log_policy_files([])))
        self.assertIn('SystemMaxUse=50M', config.read_text())
        self.assertIn('SystemMaxFileSize=5M', config.read_text())
        self.assertIn('ForwardToSyslog=no', config.read_text())
        self.assertEqual(global_config.read_text(), 'sentinel')
        with patch.object(hy, 'atomic_write') as write:
            hy.prepare_logs([hy.SERVICE, hy.VLESS_SERVICE])
            write.assert_not_called()

    def test_foreign_dropin_aborts_before_any_write(self):
        dropin = self.units/(hy.VLESS_SERVICE+'.d')/'60-hy-logs.conf'
        dropin.parent.mkdir()
        dropin.write_text('foreign')
        with patch.object(hy, 'atomic_write') as write:
            with self.assertRaises(ValueError):
                hy.prepare_logs([hy.SERVICE, hy.VLESS_SERVICE])
            write.assert_not_called()

    def test_migration_restarts_only_active_unmigrated_service(self):
        with patch.object(hy, 'load_state'), patch.object(hy, 'output', return_value=''), \
             patch.object(hy.subprocess, 'run', side_effect=lambda args, **kw: subprocess.CompletedProcess(args, 0 if args[-1]==hy.SERVICE else 3)), \
             patch.object(hy, 'run') as run, patch.object(hy.time, 'sleep'):
            hy.logs_setup()
        commands=[c.args[0] for c in run.call_args_list]
        self.assertIn(['systemctl','restart',hy.SERVICE],commands)
        self.assertNotIn(['systemctl','restart',hy.VLESS_SERVICE],commands)
        self.assertFalse(any('enable' in c or 'disable' in c for c in commands))

    def test_failed_restart_restores_previous_log_routing(self):
        original=(self.units/hy.SERVICE).read_bytes()
        failed=False
        def run(args, **kw):
            nonlocal failed
            if args == ['systemctl','restart',hy.SERVICE] and not failed:
                failed=True
                raise subprocess.CalledProcessError(1,args)
        with patch.object(hy, 'load_state'), patch.object(hy, 'output', return_value=''), \
             patch.object(hy.subprocess, 'run', return_value=subprocess.CompletedProcess([],0)), \
             patch.object(hy, 'run', side_effect=run), patch.object(hy.time, 'sleep'):
            with self.assertRaises(subprocess.CalledProcessError):
                hy.logs_setup()
        self.assertEqual((self.units/hy.SERVICE).read_bytes(),original)
        self.assertFalse(next(iter(hy.log_policy_files([]))).exists())
        self.assertFalse((self.units/(hy.SERVICE+'.d')/'60-hy-logs.conf').exists())

    def test_logs_read_both_old_and_new_namespace(self):
        with patch.object(hy,'run') as run:
            hy.show_logs(hy.SERVICE)
        self.assertIn('--namespace=+demonyxp-hy',run.call_args.args[0])


if __name__=='__main__':
    unittest.main()
