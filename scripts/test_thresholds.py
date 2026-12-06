import argparse
import contextlib
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import fix_antigravity_context as f
from test_regressions import _FakeImage


def fixture(arch, newer=False):
    data = bytearray(0x2000)
    funcs = {}

    def body(name, code):
        start = 0x100 + len(funcs) * 0x180
        data[start:start + len(code)] = code
        funcs[name] = dict(symbol=name, file_start=start, file_end=start + 0x180,
                           va_start=0x400000 + start, va_end=0x400000 + start + 0x180,
                           pc_start=start, pc_end=start + 0x180)

    def words(*values):
        return struct.pack(f'<{len(values)}I', *values)

    if arch == 'x86_64':
        body('GetPlannerConfig', bytes.fromhex('4885c07405488b4020c3'))
        body('GetPlanModel', bytes.fromhex('4885c074048b4010c3'))
        body('GetMaxTokenLimit', bytes.fromhex('4885c074048b400cc3'))
        body('applyOverride', b'\x90' * 16 + bytes.fromhex(
            '488942104889d031db31c9c9c3' if newer else '4889481031db31c9c9c3'))
        body('trampolineHost', bytes.fromhex('493b66107640') + b'\xcc' * 100)
        for name in ('readGlobalRules', 'parseRuleFile', 'convertSkillPath'):
            body(name, bytes.fromhex('b9c05d0000'))
        code = bytearray(0x100)
        code[:17] = bytes.fromhex('41b900000000eb094885d241b9204e0000')
        code[32:41] = bytes.fromhex('31d2eb05ba204e0000')
        if newer:
            code[20:25] = bytes.fromhex('44894c2420')
            code[44:48] = bytes.fromhex('89542424')
        else:
            code[20:28] = bytes.fromhex('44898c2420010000')
            code[44:51] = bytes.fromhex('89942424010000')
            code[64:82] = bytes.fromhex('8b9c24240100004889c18b842420010000e8')
        body('computeTruncated', code)
        body('checkpointNeeded', bytes.fromhex('493b66107640'))
    else:
        body('GetPlannerConfig', words(0xF9401000))
        body('GetPlanModel', words(0xB9401000))
        body('GetMaxTokenLimit', words(0xB9400C00))
        body('applyOverride', words(0xD503201F) * 4 + words(
            *([0xF9000860, 0xAA0303E0] if newer else [0xF9000801]),
            0xAA1F03E1, 0xAA1F03E2))
        entry = words(0xF9400B90, 0xEB3063FF, 0x54000209)
        body('trampolineHost', entry + b'\xcc' * 100)
        for name in ('readGlobalRules', 'parseRuleFile', 'convertSkillPath'):
            body(name, words(0xD28BB802))
        code = bytearray(0x100)
        for off, rd in ((0, 3), (32, 4)):
            code[off:off + 4] = words(0xB9800000 | rd << 5 | rd)
            code[off + 16:off + 20] = words(0xD289C400 | rd)
        body('computeTruncated', code)
        body('checkpointNeeded', entry)
    img = _FakeImage(arch, bytes(data), [('.text', 0x400000, len(data), 0, len(data), True)])
    img.fmt = 'ELF'
    return img, funcs


class ThresholdTests(unittest.TestCase):
    def test_failed_threshold_switch_keeps_installed_patch_restorable(self):
        img, funcs = fixture('x86_64')

        def image(data):
            result = _FakeImage('x86_64', data, img.segments)
            result.fmt = 'ELF'
            return result

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target, backups = root / 'agy', root / 'backups'
            target.write_bytes(img.data)
            with patch.object(f, 'BinaryImage', side_effect=image), \
                 patch.object(f, 'locate_go_functions', return_value=(0, 0x400000, funcs, {})), \
                 patch.object(f, 'choose_trampoline_host', return_value=(funcs['trampolineHost'], False)), \
                 patch.object(f, 'get_binary_version', return_value='test'), \
                 patch.object(f, 'wait_for_backends'), contextlib.redirect_stdout(io.StringIO()):
                f.patch_target(target, backups, context_limit=734000)
                installed = target.read_bytes()
                old_manifest = f.select_restore_backup(target, backups)[0]
                old_record = old_manifest.read_bytes()
                calls = []
                real_sync = f.sync_directory

                def fail_manifest_sync(directory):
                    calls.append(directory)
                    if len(calls) == 2:
                        raise OSError('manifest directory sync failed')
                    real_sync(directory)

                with patch.object(f, 'sync_directory', side_effect=fail_manifest_sync):
                    with self.assertRaises(OSError):
                        f.patch_target(target, backups, context_limit=512000)
                self.assertEqual(target.read_bytes(), installed)
                self.assertEqual(old_manifest.read_bytes(), old_record)
                self.assertEqual(f.select_restore_backup(target, backups)[0], old_manifest)
                self.assertEqual(f.analyze_binary(
                    target, backup_dir=backups, context_limit=512000)['status'], 'UNPATCHED')
                f.patch_target(target, backups, context_limit=512000)
                f.prune_old_backups(backups, [target])
                self.assertEqual(f.analyze_binary(target)['context_limit'], 512000)
                f.restore_target(target, backups)
                self.assertEqual(target.read_bytes(), img.data)

    def test_menu_and_parameter_validation(self):
        for answer, expected in (('', 512000), ('1', 512000), ('2', 734000)):
            with patch('builtins.input', return_value=answer), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(f.choose_context_limit(), expected)
        with patch('builtins.input', side_effect=['bad', '2']), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(f.choose_context_limit(), 734000)
        with patch('builtins.input', side_effect=EOFError), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                f.choose_context_limit()
        for value in ('0', '1048577', '512k', '-1'):
            with self.assertRaises(argparse.ArgumentTypeError):
                f.parse_context_limit(value)
        for limit in (1, 40000, 256000, 600000, 1048576):
            self.assertEqual(f.parse_context_limit(str(limit)), limit)

    def test_both_architectures_encode_detect_and_switch_thresholds(self):
        for arch in ('x86_64', 'arm64'):
            for newer in (False, True):
                img, funcs = fixture(arch, newer)
                builder = f.build_x86_64_plan if arch == 'x86_64' else f.build_arm64_plan
                for limit in (1, 40000, 512000, 734000, 1048576):
                    with self.subTest(arch=arch, newer=newer, limit=limit):
                        plan = builder(img, funcs, limit)
                        out = bytearray(img.data)
                        for change in plan['changes']:
                            off = int(change['offset'], 16)
                            payload = bytes.fromhex(change['after'])
                            out[off:off + len(payload)] = payload
                        trampoline = bytes.fromhex(plan['changes'][2]['after'])
                        if arch == 'x86_64':
                            encoded = struct.unpack_from('<I', trampoline, 31)[0]
                            self.assertEqual(trampoline[3:7], b'\x74\x1e\xeb\x15')
                            self.assertEqual(trampoline[28:31], b'\xc7\x40\x0c' if newer else b'\xc7\x41\x0c')
                        else:
                            low, high = struct.unpack_from('<II', trampoline, 28)
                            encoded = (low >> 5 & 0xFFFF) | (high >> 5 & 0xFFFF) << 16
                            on_null, on_valid = struct.unpack_from('<II', trampoline)
                            self.assertEqual(on_null, 0xB4000140 if newer else 0xB4000141)
                            self.assertEqual(on_valid, 0x14000006)
                            self.assertEqual(struct.unpack_from('<I', trampoline, 36)[0],
                                             0xB9000C04 if newer else 0xB9000C23)
                        self.assertEqual(encoded, limit)
                        with tempfile.TemporaryDirectory() as folder:
                            root = Path(folder)
                            target, backup = root / 'agy', root / 'original.bak'
                            target.write_bytes(out)
                            backup.write_bytes(img.data)
                            original_sha = hashlib.sha256(img.data).hexdigest()
                            patched_sha = hashlib.sha256(out).hexdigest()
                            (root / 'agy-test-manifest-a.json').write_text(json.dumps(dict(
                                sha256=original_sha, patched_sha256=patched_sha, backup_path=str(backup))))

                            def image(data):
                                result = _FakeImage(arch, data, img.segments)
                                result.fmt = 'ELF'
                                return result

                            with patch.object(f, 'BinaryImage', side_effect=image), \
                                 patch.object(f, 'locate_go_functions', return_value=(0, 0x400000, funcs, {})), \
                                 patch.object(f, 'choose_trampoline_host', return_value=(funcs['trampolineHost'], False)):
                                detected = f.analyze_binary(target, backup_dir=root)
                                self.assertEqual(detected['status'], 'ALREADY_PATCHED')
                                self.assertEqual(detected['context_limit'], limit)
                                switched = f.analyze_binary(target, backup_dir=root, context_limit=650000)
                                self.assertEqual(switched['status'], 'UNPATCHED')
                                self.assertEqual(switched['context_limit'], 650000)
                                self.assertEqual(switched['upgrade_from_backup'], str(backup))
                                self.assertEqual(switched['target_disk_sha256'], patched_sha)
                                with patch.object(f, 'get_binary_version', return_value='test'), \
                                     patch.object(f, 'wait_for_backends'), contextlib.redirect_stdout(io.StringIO()):
                                    f.patch_target(target, root, context_limit=650000)
                                self.assertEqual(f.analyze_binary(target)['context_limit'], 650000)
                                with patch.object(f, 'wait_for_backends'), contextlib.redirect_stdout(io.StringIO()):
                                    f.restore_target(target, root)
                                self.assertEqual(target.read_bytes(), img.data)

    def test_existing_734k_patch_upgrades_at_same_threshold(self):
        img, funcs = fixture('x86_64', newer=True)
        legacy = bytearray(img.data)
        for change in f.build_x86_64_plan(img, funcs, 734000)['changes']:
            offset = int(change['offset'], 16)
            payload = bytearray.fromhex(change['after'])
            if change['name'] == 'trampolineHost_trampoline':
                # Previously the 734K write was gated on a 256K input.
                payload[5:28] = bytes.fromhex('488b4a204885c974158b480c81f900e80300750a0f1f00')
            legacy[offset:offset + len(payload)] = payload

        def image(data):
            result = _FakeImage('x86_64', data, img.segments)
            result.fmt = 'ELF'
            return result

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target, backup = root / 'agy', root / 'original.bak'
            target.write_bytes(legacy)
            backup.write_bytes(img.data)
            old_hash = hashlib.sha256(legacy).hexdigest()
            (root / 'agy-test-manifest-legacy.json').write_text(json.dumps(dict(
                sha256=hashlib.sha256(img.data).hexdigest(), patched_sha256=old_hash, backup_path=str(backup))))
            with patch.object(f, 'BinaryImage', side_effect=image), \
                 patch.object(f, 'locate_go_functions', return_value=(0, 0x400000, funcs, {})), \
                 patch.object(f, 'choose_trampoline_host', return_value=(funcs['trampolineHost'], False)), \
                 patch.object(f, 'get_binary_version', return_value='test'), \
                 patch.object(f, 'wait_for_backends'), \
                 contextlib.redirect_stdout(io.StringIO()):
                report = f.analyze_binary(target, backup_dir=root)
                self.assertEqual(report['status'], 'UNPATCHED')
                self.assertEqual(report['context_limit'], 734000)
                self.assertEqual(report['target_disk_sha256'], old_hash)
                f.patch_target(target, root, context_limit=734000)
                self.assertEqual(f.analyze_binary(target, backup_dir=False)['status'], 'ALREADY_PATCHED')
                f.restore_target(target, root)
                self.assertEqual(target.read_bytes(), img.data)

    def test_cli_menu_selection_reaches_patch(self):
        target = Path('agy').resolve()
        report = {'compatible': True, 'binaries': [{'path': str(target), 'status': 'UNPATCHED'}]}
        for answer, expected in (('', 512000), ('2', 734000)):
            with patch('sys.argv', ['fix', '--target', str(target)]), \
                 patch('builtins.input', side_effect=[answer, 'Y', '2']), \
                 patch.object(f, 'preflight', return_value=report) as preflight, \
                 patch.object(f, 'wait_for_backends'), patch.object(Path, 'exists', return_value=True), \
                 patch.object(f, 'patch_target') as modify, contextlib.redirect_stdout(io.StringIO()):
                f.main()
            self.assertEqual(preflight.call_args.kwargs['context_limit'], expected)
            self.assertEqual(modify.call_args.kwargs['context_limit'], expected)

    def test_cli_custom_limit_skips_menu_and_status_detects_without_prompt(self):
        target = Path('agy').resolve()
        report = {'compatible': True, 'binaries': [{'path': str(target), 'status': 'UNPATCHED'}]}
        with patch('sys.argv', ['fix', '--target', str(target), '--context-limit', '40000']), \
             patch('builtins.input', side_effect=['Y', '2']) as prompt, \
             patch.object(f, 'preflight', return_value=report) as preflight, \
             patch.object(f, 'wait_for_backends'), patch.object(Path, 'exists', return_value=True), \
             patch.object(f, 'patch_target') as modify, contextlib.redirect_stdout(io.StringIO()):
            f.main()
        self.assertEqual(prompt.call_count, 2)
        self.assertEqual(preflight.call_args.kwargs['context_limit'], 40000)
        self.assertEqual(modify.call_args.kwargs['context_limit'], 40000)
        with patch('sys.argv', ['fix', '--target', str(target), '--status']), \
             patch('builtins.input') as prompt, \
             patch.object(f, 'preflight', return_value=report) as preflight, \
             contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as result:
            f.main()
        self.assertEqual(result.exception.code, 0)
        prompt.assert_not_called()
        self.assertIsNone(preflight.call_args.kwargs['context_limit'])

    def test_apply_truncation_and_workflow_spec_1525_layouts(self):
        def add_workflow_spec(img_buf, funcs, code_bytes):
            start = 0x100 + len(funcs) * 0x180
            buf = bytearray(img_buf)
            buf[start:start + len(code_bytes)] = code_bytes
            funcs['workflowSpecFromParsed'] = dict(
                symbol=f.TARGET_FUNC_ALIASES['convertSkillPath'][0],
                file_start=start, file_end=start + 0x180,
                va_start=0x400000 + start, va_end=0x400000 + start + 0x180,
                pc_start=start, pc_end=start + 0x180,
            )
            return bytes(buf)

        # x86_64: applyTruncation disp32 + 4889c131ff + workflowSpecFromParsed carrying 24000.
        img_x64, funcs_x64 = fixture('x86_64', newer=True)
        buf_x64 = bytearray(img_x64.data)
        cs = funcs_x64['convertSkillPath']
        buf_x64[cs['file_start']:cs['file_start'] + 16] = b'\x90' * 16
        trunc = funcs_x64['computeTruncated']
        trunc['symbol'] = f.TARGET_FUNC_ALIASES['computeTruncated'][0]
        t_code = bytearray(0x100)
        t_code[:17] = bytes.fromhex('41b900000000eb094885d241b9204e0000')
        t_code[20:28] = bytes.fromhex('44898c2420010000')
        t_code[32:41] = bytes.fromhex('31d2eb05ba204e0000')
        t_code[44:51] = bytes.fromhex('89942424010000')
        t_code[64:84] = bytes.fromhex('8b9c24240100004889c131ff8b842420010000e8')
        buf_x64[trunc['file_start']:trunc['file_start'] + len(t_code)] = t_code
        raw_x64 = add_workflow_spec(buf_x64, funcs_x64, bytes.fromhex('b9c05d0000'))
        img_x64 = _FakeImage('x86_64', raw_x64, img_x64.segments)
        img_x64.fmt = 'ELF'

        plan_x64 = f.build_x86_64_plan(img_x64, funcs_x64, 512000)
        change_names = {c['name']: c for c in plan_x64['changes']}
        self.assertIn('workflowSpecFromParsed_limit', change_names)
        self.assertEqual(int(change_names['rules_budget']['offset'], 16) - int(change_names['customizations_budget']['offset'], 16), 12)
        self.assertTrue(change_names['rules_budget']['purpose'].startswith('applyTruncation:'))

        # arm64: workflowSpecFromParsed carrying mov x2, #24000 while convertSkillPath has none.
        img_arm, funcs_arm = fixture('arm64', newer=True)
        buf_arm = bytearray(img_arm.data)
        cs_arm = funcs_arm['convertSkillPath']
        buf_arm[cs_arm['file_start']:cs_arm['file_start'] + 4] = struct.pack('<I', 0xD503201F)
        funcs_arm['computeTruncated']['symbol'] = f.TARGET_FUNC_ALIASES['computeTruncated'][0]
        raw_arm = add_workflow_spec(buf_arm, funcs_arm, struct.pack('<I', 0xD28BB802))
        img_arm = _FakeImage('arm64', raw_arm, img_arm.segments)
        img_arm.fmt = 'ELF'

        plan_arm = f.build_arm64_plan(img_arm, funcs_arm, 512000)
        arm_names = {c['name']: c for c in plan_arm['changes']}
        self.assertIn('workflowSpecFromParsed_limit', arm_names)
        self.assertTrue(arm_names['budget_reg_x3_cfg']['purpose'].startswith('applyTruncation '))

        # Both architectures also handle builds where convertSkillPath is removed and only workflowSpecFromParsed remains.
        for arch, builder, raw_case, funcs_case, skill_pat in (
            ('x86_64', f.build_x86_64_plan, raw_x64, funcs_x64, bytes.fromhex('b9c05d0000')),
            ('arm64', f.build_arm64_plan, raw_arm, funcs_arm, struct.pack('<I', 0xD28BB802)),
        ):
            only_ws_funcs = {k: dict(v) for k, v in funcs_case.items() if k != 'workflowSpecFromParsed'}
            only_ws_funcs['convertSkillPath']['symbol'] = f.TARGET_FUNC_ALIASES['convertSkillPath'][0]
            only_ws_buf = bytearray(raw_case)
            ws_start = only_ws_funcs['convertSkillPath']['file_start']
            only_ws_buf[ws_start:ws_start + len(skill_pat)] = skill_pat
            only_ws_img = _FakeImage(arch, bytes(only_ws_buf), img_x64.segments if arch == 'x86_64' else img_arm.segments)
            only_ws_img.fmt = 'ELF'
            only_ws_plan = builder(only_ws_img, only_ws_funcs, 512000)
            only_ws_names = {c['name'] for c in only_ws_plan['changes']}
            self.assertIn('workflowSpecFromParsed_limit', only_ws_names)
            self.assertNotIn('convertSkillPath_limit', only_ws_names)

        for arch, img_case, funcs_case in (('x86_64', img_x64, funcs_x64), ('arm64', img_arm, funcs_arm)):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                target, backups = root / 'agy', root / 'backups'
                target.write_bytes(img_case.data)

                def make_image(data, arch=arch, segs=img_case.segments):
                    res = _FakeImage(arch, data, segs)
                    res.fmt = 'ELF'
                    return res

                with patch.object(f, 'BinaryImage', side_effect=make_image), \
                     patch.object(f, 'locate_go_functions', return_value=(0, 0x400000, funcs_case, {})), \
                     patch.object(f, 'choose_trampoline_host', return_value=(funcs_case['trampolineHost'], False)), \
                     patch.object(f, 'get_binary_version', return_value='1.5.25'), \
                     patch.object(f, 'wait_for_backends'), \
                     contextlib.redirect_stdout(io.StringIO()):
                    f.patch_target(target, backups, context_limit=512000)
                    st512 = f.analyze_binary(target, backup_dir=backups)
                    self.assertEqual(st512['status'], 'ALREADY_PATCHED')
                    self.assertEqual(st512['context_limit'], 512000)
                    f.patch_target(target, backups, context_limit=734000)
                    st734 = f.analyze_binary(target, backup_dir=backups)
                    self.assertEqual(st734['status'], 'ALREADY_PATCHED')
                    self.assertEqual(st734['context_limit'], 734000)
                    f.restore_target(target, backups)
                    self.assertEqual(target.read_bytes(), img_case.data)

    def test_skill_limit_requires_unique_match_across_candidates(self):
        for arch, builder, pat in (
            ('x86_64', f.build_x86_64_plan, bytes.fromhex('b9c05d0000')),
            ('arm64', f.build_arm64_plan, struct.pack('<I', 0xD28BB802)),
        ):
            # Case 1: ambiguous (both convertSkillPath and workflowSpecFromParsed carry 24000)
            img, funcs = fixture(arch, newer=True)
            buf = bytearray(img.data)
            start = 0x100 + len(funcs) * 0x180
            buf[start:start + len(pat)] = pat
            funcs['workflowSpecFromParsed'] = dict(
                symbol=f.TARGET_FUNC_ALIASES['convertSkillPath'][0],
                file_start=start, file_end=start + 0x180,
                va_start=0x400000 + start, va_end=0x400000 + start + 0x180,
                pc_start=start, pc_end=start + 0x180,
            )
            img_amb = _FakeImage(arch, bytes(buf), img.segments)
            img_amb.fmt = 'ELF'
            with self.subTest(arch=arch, case='ambiguous'), self.assertRaisesRegex(RuntimeError, 'found 2'):
                builder(img_amb, funcs, 512000)

            # Case 2: missing (neither carries 24000)
            buf2 = bytearray(buf)
            cs = funcs['convertSkillPath']
            buf2[cs['file_start']:cs['file_start'] + len(pat)] = b'\x00' * len(pat)
            buf2[start:start + len(pat)] = b'\x00' * len(pat)
            img_none = _FakeImage(arch, bytes(buf2), img.segments)
            img_none.fmt = 'ELF'
            with self.subTest(arch=arch, case='missing'), self.assertRaisesRegex(RuntimeError, 'found 0'):
                builder(img_none, funcs, 512000)
