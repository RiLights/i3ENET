"""HU enum/mask preservation and independent fresh fixed-group captures."""
from dataclasses import replace
from support import OfflineCase, mocked
from i3enet import read_workflow as workflow
from i3enet.coding_preparation import CodingPreparationError
from i3enet.profiles import resolve_parameter
import test_read_workflow as rw


class DisplayTests(OfflineCase):
    def test_display_values_masks_expectations_and_all_neighbor_bits(self):
        from test_coding_preparation import fixture_snapshot
        snapshot, _ = fixture_snapshot()
        for path, address, offset, mask, shift, values in (
            ('EXBOX/DISPLAY_VARIANTE', 0x3001, 57, 0xff, 0, (1, 2)),
            ('HMI/DISPLAY_SIZE_RESOLUTION', 0x3000, 102, 0xf0, 4, (0, 2)),
            ('AUDIO_TUNER_TRAFFIC/SOUND_SIGNAL_SET', 0x3002, 26, 0x38, 3, (0, 1, 2, 3)),
        ):
            field = resolve_parameter('HU', path)
            self.assertEqual((field.group, field.offset, field.mask, field.shift),
                             (address, offset, bytes((mask,)), shift))
            for original in range(256):
                raw = bytearray(dict(snapshot.groups)[address]); raw[offset] = original
                current = replace(snapshot, groups=tuple((a, bytes(raw) if a == address else v)
                                                        for a, v in snapshot.groups))
                decoded = field.decode(bytes(raw))
                self.assertEqual(decoded['parameter_value_hex'], f'0x{(original & mask) >> shift:02X}')
                if address == 0x3002:
                    enum = (original & mask) >> shift
                    meanings = ('BMW warning chimes', 'MINI warning chimes', 'Rolls-Royce warning chimes', 'BMW i warning chimes')
                    self.assertEqual(decoded['parameter_meaning'], meanings[enum] if enum < 4 else 'unknown')
                    self.assertEqual(decoded['meaning_evidence_status'], 'SOURCE_SUPPORTED' if enum < 4 else 'UNVERIFIED')
                for value in values:
                    edit = field.edit(bytes((value,)))
                    encoded = value << shift
                    if original & mask == encoded:
                        with self.assertRaisesRegex(CodingPreparationError, 'coding_value_already_set'):
                            edit.data_groups(current)
                        continue
                    groups = dict(edit.data_groups(current))
                    logical = (original & mask) >> shift
                    if logical in values:
                        guarded = field.edit(bytes((value,)), bytes((logical,)))
                        self.assertEqual(guarded.expected_masked, mask != 0xff)
                        self.assertEqual(dict(guarded.data_groups(current)), groups)
                        wrong = field.edit(bytes((value,)), bytes((values[(values.index(logical) + 1) % len(values)],)))
                        with self.assertRaisesRegex(CodingPreparationError, 'coding_expected_value_mismatch'):
                            wrong.data_groups(current)
                    self.assertEqual(groups[address][offset], (original & ~mask) | encoded)
                    self.assertEqual(groups[address][:offset], bytes(raw[:offset]))
                    self.assertEqual(groups[address][offset + 1:], bytes(raw[offset + 1:]))
                    self.assertTrue(all(groups[a] == v for a, v in current.groups[:-1] if a != address))
            with self.assertRaisesRegex(CodingPreparationError, 'parameter_value_not_supported'):
                field.edit(b'\xff')
            wrong = field.edit(bytes((values[1],)), bytes((values[1],)))
            with self.assertRaisesRegex(CodingPreparationError, 'coding_expected_value_mismatch'):
                wrong.data_groups(snapshot)

    def test_hmi_read_uses_its_own_did_length_and_retained_proofs(self):
        for kind, path, did, length, byte, logical in (
            ('hmi', 'HMI/DISPLAY_SIZE_RESOLUTION', 0x3000, 152, 0x2b, '0x02'),
            ('audio', 'AUDIO_TUNER_TRAFFIC/SOUND_SIGNAL_SET', 0x3002, 150, 0x14, '0x02'),
        ):
          for fault in (None, 'length', 'identifier', 'software', 'raw'):
            with self.subTest(kind=kind, fault=fault):
                root = self.temporary()
                source, values = rw.ReadWorkflowTests().fixtures(root, **{kind: True}, field_byte=byte)
                sender, result = values[-1]
                if fault == 'length':
                    result = replace(result, value=result.value[:-1])
                elif fault == 'identifier':
                    result = replace(result, identifier=0x3001)
                if fault == 'software':
                    from test_evidence import synthetic_value, record
                    from i3enet.live_identity import ReceivedTCPChunk
                    from support import frame
                    svk_path, svk_result = values[-2]
                    bad = synthetic_value(records=(record(5, 0xDED, (3,15,6)), record(6, 0x1ABA, (130,26,1))))
                    svk_result = replace(svk_result, value=bad, recv_chunks=(svk_result.recv_chunks[0],
                        ReceivedTCPChunk(frame(b'\x63\xf4\x62\xf1\x01' + bad), .02)))
                    values = (*values[:-2], (svk_path, svk_result), values[-1])
                values = (*values[:-1], (sender, result))
                with mocked(values, cwd=root, forbidden=('socket.socket', 'subprocess.run', 'subprocess.Popen')) as (stack, _):
                    if fault == 'raw':
                        from pathlib import Path
                        from unittest.mock import patch
                        from i3enet import reads
                        reader = getattr(reads, 'read_' + kind)
                        def corrupt(args):
                            report = reader(args)
                            (Path(report['raw_artifacts']['directory'])/'recv-02.bin').write_bytes(b'changed')
                            return report
                        stack.enter_context(patch.object(reads, 'read_' + kind, side_effect=corrupt))
                    report = workflow.read('read-block', source, live=True, ecu='HU', parameter=path)
                self.assertEqual(report['outcome'], 'read_stopped' if fault else 'block_read')
                if fault is None:
                    self.fields(report, block=f'{did:04X}', value_byte_count=length,
                                parameter_value_hex=logical, vehicle_bytes_confirmed_sent=39)
                    if kind == 'hmi': self.assertEqual(report['parameter_meaning'], '10.25-inch display, 1280x480')
                    else: self.assertIn('rolls', report['parameter_meaning'].lower())
                    self.private(root/'private')
                else:
                    self.assertNotIn('parameter_value_hex', report)
