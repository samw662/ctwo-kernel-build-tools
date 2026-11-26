#!/usr/bin/env python3
"""CTWO image packaging entry points.

Each command retains the implementation of its original script in a separate
function scope.  This keeps its helpers and module globals private to that
command while preserving the original command-line interfaces.
"""

import json
import sys
from pathlib import Path

CONFIG = json.loads(Path(__file__).with_name('config.json').read_text())
KERNEL_ROOT = Path(CONFIG['kernel_root']).resolve()


def main():
    commands = {
        'boot': _boot_command,
        'dlkm': _dlkm_command,
        'merge-dtbs': _merge_dtbs_command,
        'erofs-archive': _erofs_archive_command,
        'dev-vbmeta': _dev_vbmeta_command,
    }
    if len(sys.argv) < 2 or sys.argv[1] not in commands:
        raise SystemExit('Usage: package.py {' + ','.join(commands) + '} [original arguments]')
    command = sys.argv[1]
    sys.argv = [f'package.py {command}', *sys.argv[2:]]
    commands[command]()


# Implementations follow below. Keep their individual scopes to avoid names
# such as main(), sha(), RELEASE and argparse state leaking between commands.


# ---- ctwo-package-boot.py ----
def _boot_namespace():
    """Package native boot images with stock-grounded CTWO device trees."""
    import argparse
    import ctypes
    import hashlib
    import json
    import os
    from pathlib import Path
    import re
    import shutil
    import struct
    import subprocess
    import sys
    import tempfile

    MAGIC = b'~Module signature appended~\n'
    BOOT_CAPACITY = 100663296
    VENDOR_BOOT_CAPACITY = 100663296

    def fail(message):
        raise SystemExit(message)

    def kernel_release():
        fields = {}
        makefile = KERNEL_ROOT / 'Makefile'
        for line in makefile.read_text().splitlines():
            match = re.fullmatch(r'(VERSION|PATCHLEVEL|SUBLEVEL)\s*=\s*(\d+)', line)
            if match:
                key, value = match.groups()
                if key in fields:
                    fail(f'Duplicate {key} in kernel Makefile')
                fields[key] = value
        if len(fields) != 3:
            fail('Missing or invalid kernel version fields in Makefile')
        fragment = KERNEL_ROOT / 'arch/arm64/configs/vendor/ctwo.config'
        local = re.search(r'^CONFIG_LOCALVERSION="([^"\n]*)"$', fragment.read_text(), re.MULTILINE)
        suffix = local.group(1) if local else ''
        if any(c.isspace() for c in suffix):
            fail('Invalid ctwo local version')
        return f"{fields['VERSION']}.{fields['PATCHLEVEL']}.{fields['SUBLEVEL']}{suffix}"

    RELEASE = kernel_release()

    def sha(path):
        h = hashlib.sha256()
        with path.open('rb') as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b''):
                h.update(chunk)
        return h.hexdigest()

    def run(*args, **kw):
        return subprocess.run(args, check=True, **kw)

    def verify_avb(path, capacity, partition, salt):
        if path.stat().st_size != capacity or capacity % 4096:
            fail(f'Invalid partition size or alignment: {path}')
        with path.open('rb') as f:
            f.seek(-64, os.SEEK_END)
            footer = f.read(64)
        magic, major, minor, original, offset, size = struct.unpack('!4s2I3Q28x', footer)
        if (magic != b'AVBf' or major != 1 or minor != 0 or original <= 0 or
            offset != (original + 4095) // 4096 * 4096 or
            size <= 0 or offset + size > capacity - 4096):
            fail(f'Invalid AVB footer or payload boundaries: {path}')
        text = subprocess.check_output(['avbtool', 'info_image', '--image', str(path)], text=True)
        expected = (r'^Algorithm:\s+NONE\s*$', r'^Flags:\s+0\s*$',
                    r'^Rollback Index:\s+0\s*$', r'^\s+Partition Name:\s+' + re.escape(partition) + r'\s*$',
                    r'^\s+Salt:\s+' + re.escape(salt) + r'\s*$',
                    r'^\s+Image Size:\s+' + str(original) + r' bytes\s*$')
        if any(not re.search(pattern, text, re.MULTILINE) for pattern in expected):
            fail(f'Unexpected AVB descriptor: {path}')
        run('avbtool', 'verify_image', '--image', str(path))
        return {'footer_offset': capacity - 64, 'original_image_size': original,
                'vbmeta_offset': offset, 'vbmeta_size': size, 'algorithm': 'NONE',
                'self_verification': 'PASS', 'oem_authentication': 'NOT VERIFIED'}

    def modinfo(path, field):
        return subprocess.check_output(['modinfo', '-F', field, str(path)], text=True).strip()

    def normalized(name):
        return name.removesuffix('.ko').replace('-', '_')

    def cpio(data):
        pos = 0
        result = []
        while pos + 110 <= len(data):
            start = pos
            header = data[pos:pos + 110]
            if header[:6] != b'070701':
                fail('Unsupported vendor ramdisk CPIO format')
            fields = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
            size, namesize = fields[6], fields[11]
            pos += 110
            if namesize < 1 or pos + namesize > len(data) or data[pos + namesize - 1] != 0:
                fail('Invalid CPIO filename')
            name = data[pos:pos + namesize - 1].decode('utf-8')
            pos = (pos + namesize + 3) & ~3
            if pos + size > len(data):
                fail('Truncated CPIO payload')
            payload = data[pos:pos + size]
            pos = (pos + size + 3) & ~3
            result.append((name, header, payload, data[start:pos]))
            if name == 'TRAILER!!!':
                return result, data[pos:]
        fail('Missing CPIO trailer')

    def verify_signature(path, cert, tmp):
        b = path.read_bytes()
        if not b.endswith(MAGIC):
            return False
        end = len(b) - len(MAGIC)
        if end < 12:
            fail(f'Invalid module signature: {path}')
        _, _, ident, _, _, _, size = struct.unpack('>BBBBB3sI', b[end-12:end])
        start = end - 12 - size
        if ident != 2 or size <= 0 or start < 0:
            fail(f'Invalid PKCS#7 trailer: {path}')
        signature = tmp / 'module-signature.der'
        payload = tmp / 'module-payload'
        signature.write_bytes(b[start:end-12])
        payload.write_bytes(b[:start])
        pem = tmp / 'certificate.pem'
        run('openssl', 'x509', '-inform', 'DER', '-in', str(cert), '-out', str(pem))
        signer = tmp / 'verified-signer.pem'
        result = subprocess.run(['openssl', 'cms', '-verify', '-binary', '-inform', 'DER',
                                 '-in', str(signature), '-content', str(payload), '-certfile', str(pem),
                                 '-noverify', '-signer', str(signer), '-out', '/dev/null'],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode:
            fail(f'Module signature verification failed: {path}: {result.stderr.decode(errors="replace").strip()}')
        verified = subprocess.check_output(['openssl', 'x509', '-in', str(signer), '-outform', 'DER'])
        if verified != cert.read_bytes():
            fail(f'Module signer does not match kernel certificate: {path}')
        return True

    def parse_symbols(path):
        result = subprocess.run(['modprobe', '--show-exports', str(path)], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode:
            from elftools.elf.elffile import ELFFile
            with path.open('rb') as f:
                table = ELFFile(f).get_section_by_name('.symtab')
                if table is None or any(s.name.startswith('__ksymtab_') for s in table.iter_symbols()):
                    fail(f'Cannot inspect module exports: {path}: {result.stderr.strip()}')
            return {}
        raw = result.stdout
        return {name: int(crc, 16) for crc, name in (line.split() for line in raw.splitlines() if line.strip())}

    def runtime_elf(path):
        from elftools.elf.elffile import ELFFile
        from elftools.elf.relocation import RelocationSection
        sections, relocations, symbols = {}, {}, []
        with path.open('rb') as f:
            elf = ELFFile(f)
            if elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_REL':
                fail(f'Invalid module ELF format: {path}')
            for section in elf.iter_sections():
                name = section.name
                if name.startswith(('.debug_', '.zdebug_', '.rel.debug_', '.rela.debug_')):
                    continue
                if isinstance(section, RelocationSection):
                    table = elf.get_section(section['sh_link'])
                    entries = []
                    for rel in section.iter_relocations():
                        symbol = table.get_symbol(rel['r_info_sym'])
                        index = symbol['st_shndx']
                        target = elf.get_section(index).name if isinstance(index, int) and index < elf.num_sections() else str(index)
                        entries.append((rel['r_offset'], rel['r_info_type'], symbol.name,
                                        symbol['st_info']['type'], target,
                                        rel['r_addend'] if rel.is_RELA() else None))
                    relocations[name] = entries
                elif section['sh_type'] == 'SHT_SYMTAB':
                    for symbol in section.iter_symbols():
                        if symbol['st_info']['bind'] in ('STB_GLOBAL', 'STB_WEAK'):
                            index = symbol['st_shndx']
                            target = elf.get_section(index).name if isinstance(index, int) and index < elf.num_sections() else str(index)
                            symbols.append((symbol.name, symbol['st_info']['bind'], symbol['st_info']['type'],
                                            target, symbol['st_value'], symbol['st_size']))
                elif name not in ('.strtab', '.shstrtab'):
                    data = b'' if section['sh_type'] == 'SHT_NOBITS' else section.data()
                    sections[name] = (section['sh_type'], section['sh_flags'], section['sh_size'],
                                      hashlib.sha256(data).hexdigest())
        return sections, relocations, sorted(symbols)

    def firmware_inputs(version, firmware):
        manifest = CONFIG['firmware_inputs']
        entry = manifest.get('android' + version)
        if not entry or Path(entry['firmware_directory']).resolve() != firmware.resolve():
            fail('No matching firmware inputs for Android ' + version)
        for name, record in entry['images'].items():
            path = firmware / name
            if not path.is_file() or path.stat().st_size != record['size'] or sha(path) != record['sha256']:
                fail('Selected firmware input changed: ' + str(path))
        return entry


    def footer_options(firmware_image, partition):
        info = subprocess.check_output(['avbtool', 'info_image', '--image', str(firmware_image)], text=True)
        block = re.search(r'    (?:Hash|Hashtree) descriptor:.*?Partition Name:\s+' + re.escape(partition) + r'\s*.*?Salt:\s+([0-9a-f]+)', info, re.S)
        if not block or not re.search(r'^Algorithm:\s+NONE$', info, re.M):
            fail('Unexpected firmware AVB footer: ' + str(firmware_image))
        options = ['--salt', block.group(1), '--algorithm', 'NONE', '--rollback_index', '0', '--flags', '0']
        for key, value in re.findall(r'^    Prop: ([^ ]+) -> \'([^\']*)\'$', info, re.M):
            options += ['--prop', key + ':' + value]
        return options, block.group(1)


    def checked_tree(out, rel, hashes):
        path = out / rel
        if not path.is_file() or hashes.get(rel) != sha(path):
            fail('Current build device tree changed or missing: ' + rel)
        return path


    def make_dtbo(out, source_root, firmware, entry, release, tmp, stock_base):
        """Use Qualcomm's techpack merger to reproduce stock's base/board split."""
        import libfdt

        prefix = 'arch/arm64/boot/dts/vendor/qcom/'
        hashes = dict(line.split('  ', 1) for line in
                      (out / 'ctwo-artifacts.sha256').read_text().splitlines())
        hashes = {name.lstrip('./'): digest for digest, name in hashes.items()}
        board = ('cliffs-ctwo-base.dtb', 'cliffs-ctwo-dvt1-overlay.dtbo',
                 'cliffs-ctwo-dvt1b-overlay.dtbo', 'cliffs-ctwo-evb3-overlay.dtbo')
        techpacks = (
            'audio/cliffs-audio', 'audio/cliffs-audio-moto-ctwo-evb3',
            'bt/cliffs-kiwi-bt-ctwo-evb3', 'camera/cliffs-camera',
            'camera/cliffs-camera-sensor-ctwo-evb3', 'data/cliffs-ipa',
            'display/display/cliffs-sde',
            'display/display/cliffs-sde-display-ctwo-evb3-overlay',
            'dsp/cliffs-dsp', 'eva/cliffs-eva', 'fingerprint/cliffs-fingerprint',
            'graphics/gpu/cliffs-gpu', 'mmrm/cliffs/cliffs-mmrm',
            'mmrm/cliffs/cliffs-mmrm-test', 'nfc/nxp/cliffs-nfc',
            'synx/synx/pineapple-synx', 'video/cliffs-vidc',
            'eSE/pineapple-ese-ctwo-evb3',
            'wlan/cliffs-kiwi-cnss-ctwo-evb3',
            'wlan/cliffs-kiwi-cnss-ctwo-dvt1b')
        base_input, tech_input, merged = (tmp / name for name in
                                          ('base-input', 'techpack-input', 'merged-dt'))
        for directory in (base_input, tech_input, merged):
            directory.mkdir()
        provenance = {}
        for name in board:
            rel = prefix + name
            path = checked_tree(out, rel, hashes)
            (base_input / name).symlink_to(path)
            provenance[rel] = sha(path)
        for name in techpacks:
            rel = prefix + name + '.dtbo'
            path = checked_tree(out, rel, hashes)
            (tech_input / (name.replace('/', '__') + '.dtbo')).symlink_to(path)
            provenance[rel] = sha(path)

        # The external DTC source is a host-tool dependency, copied into scratch.
        dtc_source = Path.home() / 'Documents/ctwo/kernel/ctwo-workspace/external/dtc'
        if not (dtc_source / 'fdtoverlaymerge.c').is_file():
            fail('Qualcomm fdtoverlaymerge host-tool source is unavailable')
        host_dtc = tmp / 'host-dtc'
        shutil.copytree(dtc_source, host_dtc, ignore=shutil.ignore_patterns('.git'))
        build_log = tmp / 'host-dtc.log'
        with build_log.open('w') as log:
            result = subprocess.run(['make', '-C', str(host_dtc), '-j4',
                                     'CFLAGS=-g -O2 -fPIC -Wall', 'fdtoverlaymerge'],
                                    stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            fail('Host fdtoverlaymerge build failed: ' + build_log.read_text()[-2000:])
        tools = Path.home() / 'Documents/ctwo/kernel/ctwo-workspace/prebuilts/kernel-build-tools/linux-x86/bin'
        env = os.environ.copy()
        env['PATH'] = str(host_dtc) + os.pathsep + str(tools) + os.pathsep + env.get('PATH', '')
        merger = Path(__file__).resolve()
        merge_log = tmp / 'merge-dtbs.log'
        with merge_log.open('w') as log:
            result = subprocess.run([sys.executable, str(merger), 'merge-dtbs', '--base', str(base_input),
                                     '--techpack', str(tech_input), '--out', str(merged),
                                     '--loglevel', 'error'], env=env, stdout=log,
                                    stderr=subprocess.STDOUT)
        if result.returncode:
            fail('Qualcomm techpack merge failed: ' + merge_log.read_text()[-2000:])
        base = merged / 'cliffs-ctwo-base.dtb'
        candidates = sorted(merged.glob('*.dtbo'))
        if not base.is_file() or len(candidates) != 6:
            fail('Qualcomm merger did not produce one CTWO base and six board overlays')

        def props(path, node):
            result = subprocess.run(['fdtget', '-p', str(path), node],
                                    capture_output=True, text=True)
            return set(result.stdout.splitlines()) if result.returncode == 0 else set()

        def identifier(path, key):
            result = subprocess.run(['fdtget', '-t', 'x', str(path), '/', key],
                                    capture_output=True, text=True)
            return result.stdout.strip() if result.returncode == 0 else ''

        def nodes(path):
            fdt = libfdt.Fdt(path.read_bytes())
            found = set()
            offset = depth = 0
            while offset >= 0 and depth >= 0:
                found.add(fdt.get_path(offset))
                try:
                    offset, depth = fdt.next_node(offset, depth)
                except libfdt.FdtException:
                    break
            return found

        if props(base, '/__symbols__') != props(stock_base, '/__symbols__'):
            fail('Merged CTWO base does not expose the stock symbol inventory')
        if nodes(base) != nodes(stock_base):
            fail('Merged CTWO base lacks stock hardware nodes')
        stock_table = (firmware / 'dtbo.img').read_bytes()
        magic, total, header, row_size, count, offset, page, version = struct.unpack_from('>8I', stock_table)
        if (magic, header, row_size, count, offset, page, version) != (0xd7b7ab1e, 32, 32, 7, 32, 4096, 0):
            fail('Unsupported stock CTWO DTBO table')
        selected = []
        for index in range(6):
            size, position, ident, rev, c0, c1, c2, c3 = struct.unpack_from('>8I', stock_table, offset + index * row_size)
            if any((ident, rev, c0, c1, c2, c3)) or position + size > total:
                fail('Unsupported stock CTWO DTBO entry metadata')
            stock = tmp / ('stock-entry-%d.dtbo' % index)
            stock.write_bytes(stock_table[position:position + size])
            properties = ('qcom,msm-id', 'qcom,board-id', 'qcom,pmic-id')
            matches = [path for path in candidates
                       if all(identifier(path, key) == identifier(stock, key) for key in properties)
                       and props(path, '/__symbols__') == props(stock, '/__symbols__')
                       and props(path, '/__fixups__') == props(stock, '/__fixups__')]
            if len(matches) != 1:
                fail('Source-built CTWO overlay does not uniquely match stock entry ' + str(index))
            candidate = matches[0]
            candidates.remove(candidate)
            native_effective = tmp / ('native-effective-%d.dtb' % index)
            stock_effective = tmp / ('stock-effective-%d.dtb' % index)
            run('fdtoverlay', '-i', str(base), '-o', str(native_effective), str(candidate))
            run('fdtoverlay', '-i', str(stock_base), '-o', str(stock_effective), str(stock))
            if nodes(native_effective) != nodes(stock_effective):
                fail('CTWO effective hardware node layout differs from stock entry ' + str(index))
            if b'video_mvs0_reset' not in native_effective.read_bytes():
                fail('Current CTWO video reset is absent from entry ' + str(index))
            selected.append(candidate)
        if candidates:
            fail('Unmatched source-built CTWO overlays')
        avf_source = tmp / 'ctwo-avf.dts'
        avf_source.write_text('/dts-v1/; /plugin/; / { fragment@avf { target-path = "/"; '
                              '__overlay__ { avf { guest { common { log = <1>; ramdump = <0>; }; '
                              'microdroid { adb = <1>; }; }; }; }; }; __fixups__ { }; };\n')
        avf = tmp / 'ctwo-avf.dtbo'
        run('dtc', '-q', '-@', '-I', 'dts', '-O', 'dtb', '-o', str(avf), str(avf_source))
        size, position = struct.unpack_from('>2I', stock_table, offset + 6 * row_size)
        if avf.read_bytes() != stock_table[position:position + size]:
            fail('Source-built AVF entry differs from stock entry six')
        selected.append(avf)
        image = release / 'dtbo.img'
        run(str(tools / 'mkdtimg'), 'create', str(image), '--page_size=4096',
            *(str(path) for path in selected))
        raw = image.read_bytes()
        _, _, _, _, actual_count, table_offset, _, _ = struct.unpack_from('>8I', raw)
        if actual_count != 7:
            fail('Native CTWO DTBO entry count changed')
        for index, expected in enumerate(selected):
            size, position, ident, rev, c0, c1, c2, c3 = struct.unpack_from('>8I', raw, table_offset + index * 32)
            if any((ident, rev, c0, c1, c2, c3)) or raw[position:position + size] != expected.read_bytes():
                fail('Native CTWO DTBO payload changed at entry ' + str(index))
        options, salt = footer_options(firmware / 'dtbo.img', 'dtbo')
        run('avbtool', 'add_hash_footer', '--image', str(image),
            '--partition_size', str(entry['images']['dtbo.img']['size']),
            '--partition_name', 'dtbo', '--hash_algorithm', 'sha256', *options)
        verify_avb(image, entry['images']['dtbo.img']['size'], 'dtbo', salt)
        packaged_base = release / 'ctwo-merged-base.dtb'
        shutil.copyfile(base, packaged_base)
        return {'base_dtb': {'path': packaged_base.name, 'sha256': sha(packaged_base)},
                'compiled_overlay_hashes': provenance, 'merger_sha256': sha(merger),
                'dtbo_entries': [{'index': i, 'sha256': sha(path), 'size': path.stat().st_size}
                                 for i, path in enumerate(selected)],
                'selected_index': entry['dtbo_selected_index'],
                'selected_board_id': entry['physical_board_id']}


    def main():
        ap = argparse.ArgumentParser()
        for name in ('out', 'firmware', 'release', 'android-version'):
            ap.add_argument('--' + name, required=True)
        args = ap.parse_args()
        out, firmware, release = (Path(value).resolve() for value in
                                  (args.out, args.firmware, args.release))
        source_root = KERNEL_ROOT
        entry = firmware_inputs(args.android_version, firmware)
        layout = CONFIG['module_layout']
        uts = re.fullmatch(r'#define UTS_RELEASE "([^"]+)"\s*', (out / 'include/generated/utsrelease.h').read_text())
        if not uts or uts.group(1) != RELEASE:
            fail('Build release differs from current CTWO configuration')
        prov = json.loads((out / 'ctwo-build-provenance.json').read_text())
        from validate import source_snapshot, verify_pipeline
        verify_pipeline(out, Path(__file__).resolve().parents[1])
        built_snapshot = source_snapshot(source_root, source_root)
        if any(built_snapshot[key] != prov[key]
               for key in ('source_head', 'source_dirty', 'source_sha256', 'source_submodules')):
            fail('Current source differs from built source')
        for rel, digest in prov['files'].items():
            if sha(out / rel) != digest:
                fail('Current build provenance mismatch: ' + rel)
        sources = {Path(rel).name: out / rel for rel in prov['modules']}
        if len(sources) != len(prov['modules']):
            fail('Duplicate native module filename')
        for rel, digest in prov['modules'].items():
            if sha(out / rel) != digest:
                fail('Current module changed: ' + rel)
        if not release.is_dir() or any(release.iterdir()):
            fail('Release staging directory must be empty')
        names = set(layout['vendor_boot']['modules'])
        if not names <= sources.keys() or {'zram.ko', 'watchdogtest.ko'} & names:
            fail('First-stage layout contains unavailable or excluded module')
        with tempfile.TemporaryDirectory(prefix='ctwo-boot-') as td:
            tmp = Path(td)
            unpack = tmp / 'firmware'; unpack.mkdir()
            info = subprocess.check_output(['unpack_bootimg', '--boot_img', str(firmware / 'vendor_boot.img'),
                                            '--out', str(unpack)], text=True)
            if 'vendor boot image header version: 4' not in info or info.count('vendor_ramdisk00:') != 1:
                fail('Unsupported selected firmware vendor_boot layout')
            old, tail = cpio(subprocess.check_output(['lz4', '-d', '-c', str(unpack / 'vendor_ramdisk00')]))
            staging = tmp / 'scan/lib/modules' / RELEASE
            staging.mkdir(parents=True)
            strip = Path.home() / CONFIG['toolchain_path']
            if not strip.is_absolute(): strip = Path.home() / strip
            sign, key, cert = (out / 'scripts/sign-file', out / 'certs/signing_key.pem',
                               out / 'certs/signing_key.x509')
            for name in sorted(names):
                src, dst = sources[name], staging / name
                if not modinfo(src, 'vermagic').startswith(RELEASE + ' '):
                    fail('First-stage vermagic mismatch: ' + name)
                run(str(strip / 'llvm-strip'), '--strip-debug', '-o', str(dst), str(src))
                run(str(sign), 'sha1', str(key), str(cert), str(dst))
                if runtime_elf(src) != runtime_elf(dst) or not verify_signature(dst, cert, tmp):
                    fail('First-stage signature or ELF mismatch: ' + name)
            (staging / 'modules.order').write_text(''.join(name + '\n' for name in sorted(names)))
            (staging / 'modules.builtin').write_text('')
            (staging / 'modules.builtin.modinfo').write_text('')
            depmod = Path.home() / 'Documents/ctwo/kernel/ctwo-workspace/prebuilts/kernel-build-tools/linux-x86/bin/depmod'
            run(str(depmod), '-b', str(tmp / 'scan'), RELEASE)
            metadata = {}
            for name in ('modules.dep', 'modules.alias', 'modules.softdep'):
                data = (staging / name).read_text()
                if name == 'modules.dep':
                    data = '\n'.join('/lib/modules/' + left + ':' +
                                      (' ' + ' '.join('/lib/modules/' + value for value in right.split()) if right.strip() else '')
                                      for left, _, right in (line.partition(':') for line in data.splitlines())) + '\n'
                metadata['lib/modules/' + name] = data.encode()
            for name, key in (('modules.load', 'load'), ('modules.load.recovery', 'load_recovery')):
                requested = layout['vendor_boot'][key]
                if len(requested) != len(set(requested)) or not set(requested) <= names:
                    fail('Invalid first-stage load list: ' + name)
                metadata['lib/modules/' + name] = ('\n'.join(requested) + '\n').encode()
            load = layout['vendor_boot']['load']
            for early, late in (('gh_mem_notifier.ko', 'mem_buf_dev.ko'),
                                ('zsmalloc.ko', 'mem_buf_dev.ko')):
                if early not in load or late not in load or load.index(early) >= load.index(late):
                    fail('First-stage dependency load order: ' + early + ' -> ' + late)
            by_module = {normalized(name): name for name in names}
            builtin = {normalized(Path(name).name) for name in (out / 'modules.builtin').read_text().splitlines()}
            for key in ('load', 'load_recovery'):
                pending = list(layout['vendor_boot'][key]); seen = set()
                while pending:
                    name = pending.pop()
                    if name in seen: continue
                    seen.add(name)
                    for dep in filter(None, modinfo(staging / name, 'depends').split(',')):
                        norm = normalized(dep)
                        if norm not in builtin:
                            if norm not in by_module:
                                fail('First-stage dependency missing: ' + name + ' -> ' + dep)
                            pending.append(by_module[norm])
            template = next((row for row in old if row[0] == 'lib/modules/gh_arm_drv.ko'), None)
            if template is None:
                fail('Selected firmware lacks CPIO module metadata template')
            def record(row, name, payload, inode=None):
                head = bytearray(row[1]); head[54:62] = f'{len(payload):08x}'.encode()
                head[94:102] = f'{len(name.encode()) + 1:08x}'.encode()
                if inode is not None: head[6:14] = f'{inode:08x}'.encode()
                blob = bytes(head) + name.encode() + b'\0'
                blob += b'\0' * (-len(blob) % 4)
                blob += payload
                return blob + b'\0' * (-len(blob) % 4)
            archive = bytearray(); inserted = set(); seen_metadata = set()
            for row in old:
                name, _, payload, raw = row
                if name == 'TRAILER!!!':
                    for offset, missing in enumerate(sorted(names - inserted), 1):
                        archive += record(template, 'lib/modules/' + missing,
                                          (staging / missing).read_bytes(),
                                          int(template[1][6:14], 16) + 1000 + offset)
                if name in metadata:
                    raw = record(row, name, metadata[name]); seen_metadata.add(name)
                elif name.startswith('lib/modules/') and name.endswith('.ko'):
                    module = Path(name).name
                    if module not in names: continue
                    raw = record(row, name, (staging / module).read_bytes()); inserted.add(module)
                archive += raw
            if set(metadata) != seen_metadata:
                fail('Firmware ramdisk lacks required module metadata records')
            archive += tail
            packed_cpio = tmp / 'ramdisk.cpio'; packed_cpio.write_bytes(archive)
            packed = tmp / 'ramdisk.lz4'
            run('lz4', '-l', '-9', '-f', '-q', str(packed_cpio), str(packed))
            image = out / 'arch/arm64/boot/Image'
            capacities = entry['partition_bytes']
            run('mkbootimg', '--header_version', '4', '--pagesize', '4096', '--kernel', str(image),
                '--output', str(release / 'boot.img'))
            options, salt = footer_options(firmware / 'boot.img', 'boot')
            run('avbtool', 'add_hash_footer', '--image', str(release / 'boot.img'),
                '--partition_size', str(capacities['boot']), '--partition_name', 'boot',
                '--hash_algorithm', 'sha256', *options)
            verify_avb(release / 'boot.img', capacities['boot'], 'boot', salt)
            trees = make_dtbo(out, source_root, firmware, entry, release, tmp, unpack / 'dtb')
            dtb = release / trees['base_dtb']['path']
            bootconfig = unpack / 'bootconfig'
            stock_header = (firmware / 'vendor_boot.img').read_bytes()[:2128]
            cmdline = stock_header[28:2076].split(b'\0', 1)[0].decode()
            run('mkbootimg', '--header_version', '4', '--pagesize', '4096', '--base', '0',
                '--kernel_offset', '0x8000', '--ramdisk_offset', '0x01000000',
                '--tags_offset', '0x100', '--dtb_offset', '0x01f00000',
                '--vendor_cmdline', cmdline, '--board', '', '--dtb', str(dtb),
                '--vendor_bootconfig', str(bootconfig), '--ramdisk_type', 'platform',
                '--ramdisk_name', '', '--vendor_ramdisk_fragment', str(packed),
                '--vendor_boot', str(release / 'vendor_boot.img'))
            options, salt = footer_options(firmware / 'vendor_boot.img', 'vendor_boot')
            run('avbtool', 'add_hash_footer', '--image', str(release / 'vendor_boot.img'),
                '--partition_size', str(capacities['vendor_boot']), '--partition_name', 'vendor_boot',
                '--hash_algorithm', 'sha256', *options)
            verify_avb(release / 'vendor_boot.img', capacities['vendor_boot'], 'vendor_boot', salt)
            check = tmp / 'check'; check.mkdir()
            subprocess.check_output(['unpack_bootimg', '--boot_img', str(release / 'vendor_boot.img'),
                                     '--out', str(check)], text=True)
            if (check / 'dtb').read_bytes() != dtb.read_bytes() or (check / 'bootconfig').read_bytes() != bootconfig.read_bytes():
                fail('Packaged vendor_boot tree or bootconfig mismatch')
            final, _ = cpio(subprocess.check_output(['lz4', '-d', '-c', str(check / 'vendor_ramdisk00')]))
            final_names = {Path(name).name for name, _, _, _ in final
                           if name.startswith('lib/modules/') and name.endswith('.ko')}
            if final_names != names:
                fail('Packaged first-stage module inventory mismatch')
            for name, _, payload, _ in final:
                if name.startswith('lib/modules/') and name.endswith('.ko'):
                    if hashlib.sha256(payload).hexdigest() != sha(staging / Path(name).name):
                        fail('Packaged first-stage module changed: ' + name)
            manifest = {'kernel_sha256': sha(image), 'module_names': sorted(names),
                        'module_load': load, 'firmware_android_version': args.android_version,
                        'firmware_inputs': entry['images'], 'bootconfig_sha256': sha(bootconfig),
                        'device_trees': trees, 'images': {name: sha(release / (name + '.img'))
                                                        for name in ('boot', 'vendor_boot', 'dtbo')}}
            (release / 'boot-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
            print('[ok] native boot, vendor_boot and dtbo images', flush=True)
    return locals()


# ---- ctwo-package-dlkm.py ----
def _dlkm_namespace():
    """Create native CTWO DLKM development images without changing stock inputs."""
    import argparse,collections,ctypes,hashlib,json,os,pathlib,runpy,shutil,struct,subprocess,sys,tempfile
    from concurrent.futures import ThreadPoolExecutor
    from elftools.elf.elffile import ELFFile
    P=pathlib.Path
    BOOT_HELPER=_boot_namespace()
    RELEASE=BOOT_HELPER['RELEASE']
    def fail(s):raise SystemExit(s)
    def sha(p):
     h=hashlib.sha256()
     with p.open('rb') as f:
      for x in iter(lambda:f.read(1048576),b''):h.update(x)
     return h.hexdigest()
    def call(args,**kw):return subprocess.run([str(x) for x in args],check=True,**kw)
    def output(args):return subprocess.check_output([str(x) for x in args],text=True).strip()
    def info(p,k):return output(['modinfo','-F',k,p])
    def norm(s):return s.removesuffix('.ko').replace('-','_')
    def main():
     ap=argparse.ArgumentParser()
     for x in ('out','firmware','release','android-version'):ap.add_argument('--'+x,required=True)
     a=ap.parse_args();out,stock,release=map(P,(a.out,a.firmware,a.release));build=release.parent;image=out/'arch/arm64/boot/Image';IMAGE=sha(image)
     firmware=BOOT_HELPER['firmware_inputs'](a.android_version,stock)
     layout=CONFIG['module_layout']
     STOCK={}
     for part in ('system_dlkm','vendor_dlkm'):
      options,salt=BOOT_HELPER['footer_options'](stock/(part+'.img'),part)
      superblock=output(['dump.erofs','-s',stock/(part+'.img')])
      import re
      match=re.search(r'^Filesystem UUID:\s+([0-9a-f-]+)$',superblock,re.M)
      if not match:fail('Selected firmware EROFS UUID missing: '+part)
      STOCK[part]=(firmware['images'][part+'.img']['sha256'],firmware['partition_bytes'][part],salt,match.group(1))
     prov=json.loads((out/'ctwo-build-provenance.json').read_text())
     from validate import verify_pipeline
     verify_pipeline(out, P(__file__).resolve().parents[1])
     if prov['files']['arch/arm64/boot/Image']!=IMAGE:fail('Preserved Image provenance mismatch')
     for rel,digest in prov['modules'].items():
      if sha(out/rel)!=digest:fail('Preserved module provenance mismatch: '+rel)
     if not (release/'boot.img').is_file() or not (release/'vendor_boot.img').is_file():fail('Matching boot pair missing')
     pm=json.loads((release/'boot-manifest.json').read_text());pair=release
     if pm['kernel_sha256']!=IMAGE:fail('Boot pair does not match preserved Image')
     for part,(h,cap,_,_) in STOCK.items():
      if sha(stock/(part+'.img'))!=h:fail('Selected firmware DLKM input changed: '+part)
     capacities=CONFIG['partition_capacities']
     for part in STOCK:
      if capacities['partition_bytes'][part]!=STOCK[part][1]:fail('Recorded active partition capacity differs: '+part)
     current={P(rel).name:out/rel for rel in prov['modules']}
     if len(current)!=len(prov['modules']):fail('Ambiguous preserved module names')
     inventory=tempfile.TemporaryDirectory(prefix='ctwo-inventory-')
     if True:
      inv=P(inventory.name);stockdirs={}
      for part in STOCK:
       root=inv/part;root.mkdir();call(['fsck.erofs','--extract='+str(root),stock/(part+'.img')],stdout=subprocess.DEVNULL)
       stockdirs[part]=root
      bootnames=set(pm['module_names']);wanted={}
      wanted['system_dlkm']=set(layout['system_dlkm']['modules'])
      wanted['vendor_dlkm']=set(layout['vendor_dlkm']['modules'])
      if bootnames!=set(layout['vendor_boot']['modules']):fail('First-stage layout differs from signed boot image')
      if {'zram.ko','watchdogtest.ko'} & (bootnames|wanted['system_dlkm']|wanted['vendor_dlkm']):fail('Excluded module in CTWO layout')
      records={}
      for part,names in [('vendor_boot',bootnames),*wanted.items()]:
       for n in names:
        rec=records.setdefault(n,{'name':n,'partitions':{}})
        if part=='vendor_boot':rec['partitions'][part]={}
        elif part=='system_dlkm':
         rec['partitions'][part]={'stage_path':'partitions/system_dlkm/lib/modules/'+RELEASE+'/'+layout[part]['modules'][n]}
        else:
         rec['partitions'][part]={'stage_path':'partitions/vendor_dlkm/lib/modules/'+n}
      if set(records)-set(current):fail('Missing preserved modules: '+str(set(records)-set(current)))
      # The CTWO layout identifies partition roles; every binary comes from the current build.
      sources={n:current[n] for n in wanted['system_dlkm']|wanted['vendor_dlkm']}
      provenance={n:{'source':str(current[n]),'source_sha256':sha(current[n]),'origin':'preserved current build','partitions':sorted(records[n]['partitions'])} for n in sources}
      system_inventory=stockdirs['system_dlkm'];vendor_inventory=stockdirs['vendor_dlkm']
     kiwi=sources['qca_cld3_kiwi_v2.ko'];kiwi_cmd=out/'vendor/qcom/opensource/wlan/qcacld-3.0/core/hdd/src/.wlan_hdd_main.o.cmd'
     if not __import__('re').search(r'-DWLAN_CTRL_NAME=[^ ]*wlan[^ ]*',kiwi_cmd.read_text()) or b'qcwlanstate' not in kiwi.read_bytes():fail('Kiwi WLAN control interface is not evidenced in the native build')
     # The boot packager verified the first-stage inventory against the same build.
     helper=BOOT_HELPER
     graph_sources={n:current[n] for n in records}
     if set(graph_sources)!=set(records):fail('Native module graph incomplete')
     # Read exports and imported versions from the ELF modules.
     exports={};versions={};namespaces={};owners={};needed=set()
     for n,p in sorted(graph_sources.items()):
      if not info(p,'vermagic').startswith(RELEASE+' '):fail('Graph vermagic mismatch: '+n)
      imp=output(['modprobe','--dump-modversions',p]).splitlines();versions[n]={sym:int(crc,16) for crc,sym in (x.split() for x in imp)}
      if not versions[n]:fail('No versioned imports: '+n)
      namespaces[n]=set(info(p,'import_ns').splitlines());needed.update(versions[n]);ex=helper['parse_symbols'](p)
      for sym,crc in ex.items():
       if sym in exports:fail('Duplicate native export: '+sym)
       exports[sym]=(crc,n)
      owners[n]=[norm(x) for x in info(p,'depends').split(',') if x]
     from elftools.elf.elffile import ELFFile
     kern={};linked={};sectioncache={}
     with (out/'vmlinux').open('rb') as f:
      e=ELFFile(f);tab=e.get_section_by_name('.symtab')
      if tab is None:fail('Missing vmlinux symbols')
      for x in tab.iter_symbols():
       n=x.name
       if n in ('__cert_list_start','__cert_list_end','gki_unprotected_symbols','gki_protected_exports_symbols'):linked[n]=x
       if not n.startswith('__crc_') or n[6:] not in needed:continue
       idx=x['st_shndx']
       if idx=='SHN_ABS':kern[n[6:]]=x['st_value']
       elif isinstance(idx,int):
        sec=e.get_section(idx);off=x['st_value']-sec['sh_addr']
        if sec['sh_type']!='SHT_NOBITS' and 0<=off<=sec.data_size-4:
         if idx not in sectioncache:sectioncache[idx]=sec.data()
         kern[n[6:]]=struct.unpack_from('<I',sectioncache[idx],off)[0]
      cert=out/'certs/signing_key.x509';start=linked.get('__cert_list_start');end=linked.get('__cert_list_end')
      if start is None or end is None or start['st_shndx']!=end['st_shndx']:fail('Cannot verify trusted kernel certificate')
      sec=e.get_section(start['st_shndx']);off=start['st_value']-sec['sh_addr']
      if cert.read_bytes() not in sec.data()[off:off+end['st_value']-start['st_value']]:fail('Signing certificate not linked in vmlinux')
      import re
      lists={}
      for label,file,macro in [('allowed','gki_module_unprotected.h','MAX_UNPROTECTED_NAME_LEN'),('protected','gki_module_protected_exports.h','MAX_PROTECTED_EXPORTS_NAME_LEN')]:
       text=(out/'include/generated'/file).read_text();values=set(re.findall(r'"([^\"]+)"',text));match=re.search(r'#define\s+'+macro+r'\s+\((\d+)\)',text);sn='gki_unprotected_symbols' if label=='allowed' else 'gki_protected_exports_symbols';sym=linked.get(sn)
       if not values or not match or sym is None:fail('Missing GKI allowlist')
       width=int(match.group(1));sec=e.get_section(sym['st_shndx']);off=sym['st_value']-sec['sh_addr'];raw=sec.data()[off:off+sym['st_size']];actual={raw[i:i+width].split(b'\0',1)[0].decode() for i in range(0,len(raw),width)}
       if len(raw)%width or actual!=values:fail('GKI generated/linked list mismatch: '+label)
       lists[label]=values
     # Check CRCs and namespaces against actual providers.
     symvers={};symvers_lines={};sv=[out/'Module.symvers']+list((out/'vendor').rglob('Module.symvers'))
     for source in graph_sources.values():
      parent=source.parent
      while parent!=parent.parent:
       candidate=parent/'Module.symvers'
       if candidate.is_file() and candidate not in sv:sv.append(candidate)
       if parent==out:break
       parent=parent.parent
     for p in sv:
      for line in p.read_text().splitlines():
       x=line.split('\t')
       if len(x)<4:fail('Malformed Module.symvers: '+str(p))
       value=(int(x[0],16),x[4] if len(x)>4 else '')
       if x[1] in symvers and symvers[x[1]]!=value:fail('Conflicting symbol CRC or namespace: '+x[1])
       symvers[x[1]]=value
       symvers_lines.setdefault(x[1],line)
     kernel_names={line.split('\t')[1] for line in (out/'Module.symvers').read_text().splitlines()
                   if len(line.split('\t'))>=3 and line.split('\t')[2]=='vmlinux'}
     duplicates=kernel_names.intersection(exports)
     if duplicates:fail('Module exports duplicate kernel symbols: '+', '.join(sorted(duplicates)))
     name_map={norm(n):n for n in records};builtin={norm(P(x).name) for x in (out/'modules.builtin').read_text().splitlines() if x.endswith('.ko')}
     if len(name_map)!=len(records):fail('Normalized module name collision')
     for n,im in versions.items():
      for dep in owners[n]:
       if dep not in name_map and dep not in builtin:fail('Missing dependency: '+n+' -> '+dep)
      for sym,crc in im.items():
       if symvers.get(sym,(None,''))[0]!=crc:fail('Missing Module.symvers CRC: '+n+' '+sym)
       ns=symvers[sym][1]
       if ns and ns not in namespaces[n]:fail('Missing namespace: '+n+' '+sym+' '+ns)
       actual=exports.get(sym)
       if actual:
        if actual[0]!=crc:fail('Module provider CRC mismatch: '+n+' '+sym)
        if n in bootnames and actual[1] not in bootnames and sym not in lists['allowed']:fail('Unsigned boot consumer cannot import signed DLKM provider: '+n+' '+sym)
       elif kern.get(sym)!=crc:fail('No actual matching provider: '+n+' '+sym)
     print(f'[ok] symbol graph: {sum(map(len,versions.values()))} imports',flush=True)
     destroot=build;dest=release
     if (dest/'system_dlkm.img').exists() or (dest/'vendor_dlkm.img').exists():fail('Refusing to overwrite existing DLKM images')
     tools=P.home()/'Documents/ctwo/kernel/ctwo-workspace/prebuilts/kernel-build-tools/linux-x86/bin';clang=P(os.environ.get('CTWO_CLANG_BIN') or P.home()/CONFIG['toolchain_path']);strip=clang/'llvm-strip';sign=out/'scripts/sign-file';key=out/'certs/signing_key.pem';cert=out/'certs/signing_key.x509'
     public=subprocess.check_output(['openssl','pkey','-in',str(key),'-pubout','-outform','DER']);pem=subprocess.check_output(['openssl','x509','-inform','DER','-in',str(cert),'-pubkey','-noout']);cpub=subprocess.run(['openssl','pkey','-pubin','-outform','DER'],input=pem,stdout=subprocess.PIPE,check=True).stdout
     if public!=cpub:fail('Module key/certificate mismatch')
     with tempfile.TemporaryDirectory(prefix='.ctwo-dlkm-',dir=destroot) as td:
      tmp=P(td);candidate=tmp/'candidate';candidate.mkdir();overlay=tmp/'overlay';overlay.mkdir();scratch=tmp/'scratch';scratch.mkdir();system=overlay/'system_dlkm/lib/modules'/RELEASE;vendor=overlay/'vendor_dlkm/lib/modules';system.mkdir(parents=True);vendor.mkdir(parents=True)
      # Strip and sign copies, then check signatures and ELF content.
      def prepare(n):
       r=records[n];part='system_dlkm' if n in wanted['system_dlkm'] else 'vendor_dlkm';rel=P(r['partitions'][part]['stage_path']).relative_to('partitions')
       if part=='system_dlkm':
        if len(rel.parts)<5 or rel.parts[:3]!=('system_dlkm','lib','modules'):fail('Invalid system module inventory path: '+str(rel))
        rel=P(*rel.parts[:3],RELEASE,*rel.parts[4:])
       destfile=overlay/rel;destfile.parent.mkdir(parents=True,exist_ok=True);src=sources[n]
       call([strip,'--strip-debug','-o',destfile,src]);call([sign,'sha1',key,cert,destfile])
       one=scratch/n;one.mkdir()
       if not helper['verify_signature'](destfile,cert,one):fail('Missing signed copy: '+n)
       if helper['runtime_elf'](src)!=helper['runtime_elf'](destfile):fail('Stripping or signing changed runtime ELF: '+n)
       return n,{'path':str(rel),'sha256':sha(destfile),'size':destfile.stat().st_size,'signature':'verified against built-in certificate'}
      built={}
      with ThreadPoolExecutor(max_workers=6) as pool:
       for n,result in pool.map(prepare,sorted(sources)):
        built[n]=result
      print(f'[ok] signed {len(built)} modules',flush=True)
      sysstock=system_inventory/'lib/modules';dirs=[p for p in sysstock.iterdir() if p.is_dir()];
      if len(dirs)!=1:fail('Unexpected stock system release directories')
      oldrelease=dirs[0].name;vendorstock=vendor_inventory/'lib/modules'
      (system/'modules.load').write_text('\n'.join(layout['system_dlkm']['load'])+'\n')
      (vendor/'modules.load').write_text('\n'.join(layout['vendor_dlkm']['load'])+'\n')
      for n in ('modules.builtin','modules.builtin.modinfo'):shutil.copyfile(out/n,system/n)
      shutil.copyfile(out/'modules.order',system/'modules.order')
      depmod=tools/'depmod'
      def depmod_run(root):
       # Cross-partition providers were checked against their actual ELF exports above.
       # A partition-local depmod scan cannot enumerate those external modules.
       r=subprocess.run([str(depmod),'-b',str(root),RELEASE],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
       if r.returncode or r.stderr.strip():fail('depmod failed: '+r.stderr.strip())
      depmod_run(overlay/'system_dlkm')
      scan=tmp/'vendor-scan';scanmods=scan/'lib/modules'/RELEASE;scanmods.mkdir(parents=True)
      for n in wanted['vendor_dlkm']:shutil.copyfile(vendor/n,scanmods/n)
      (scanmods/'modules.order').write_text(''.join(x+'\n' for x in (vendor/'modules.load').read_text().splitlines() if (scanmods/x).is_file()));(scanmods/'modules.builtin').write_text('');(scanmods/'modules.builtin.modinfo').write_text('');depmod_run(scan)
      lines=[]
      for line in (scanmods/'modules.dep').read_text().splitlines():
       l,sep,r=line.partition(':')
       if not sep:fail('Malformed vendor modules.dep')
       fields=[l.strip(),*r.split()];mapped=[]
       for x in fields:
        name=P(x).name
        if not (vendor/name).is_file():fail('Invalid vendor module path: '+x)
        mapped.append('/vendor/lib/modules/'+name)
       lines.append(mapped[0]+':'+(' '+' '.join(mapped[1:]) if len(mapped)>1 else ''))
      (vendor/'modules.dep').write_text('\n'.join(lines)+'\n');shutil.copyfile(scanmods/'modules.alias',vendor/'modules.alias')
      system_soft=(system/'modules.softdep').read_text().splitlines()
      vendor_soft=(scanmods/'modules.softdep').read_text().splitlines()
      extra=layout['vendor_dlkm']['softdep']
      (system/'modules.softdep').write_text('\n'.join(system_soft)+'\n')
      (vendor/'modules.softdep').write_text('\n'.join(vendor_soft+[line for line in extra if line not in vendor_soft])+'\n')
      for part,root in [('system_dlkm',system),('vendor_dlkm',vendor)]:
       listed=(root/'modules.load').read_text().splitlines()
       for n in listed:
        if n and not n.startswith('#') and not (root/n).is_file():fail('Missing CTWO load-list entry: '+part+' '+n)
       aliases=set((root/'modules.alias').read_text().splitlines())
       for path in root.rglob('*.ko'):
        module_name=info(path,'name')
        for alias in info(path,'alias').splitlines():
         if alias and f'alias {alias} {module_name}' not in aliases:fail('Native alias absent from generated metadata: '+part+' '+path.name+' '+alias)
      for n in ('cfg80211.ko','mac80211.ko','qca_cld3_kiwi_v2.ko'):
       if n not in (vendor/'modules.load').read_text().splitlines():fail('WLAN module absent from CTWO vendor load list: '+n)
      for n in ('rfkill.ko','libarc4.ko'):
       if not any(x.endswith('/'+n) for x in (system/'modules.load').read_text().splitlines()):fail('WLAN system provider absent from CTWO load list: '+n)
      system_requested={P(x).name for x in (system/'modules.load').read_text().splitlines() if x and not x.startswith('#')}
      vendor_requested={P(x).name for x in (vendor/'modules.load').read_text().splitlines() if x and not x.startswith('#')}
      blocklist=set()
      for line in (vendorstock/'system_dlkm.modules.blocklist').read_text().splitlines():
       fields=line.split()
       if len(fields)>=2 and fields[0]=='blocklist':blocklist.add(norm(fields[1]))
      boot_early=set(pm['module_names']);cross=[]
      for n in sorted(vendor_requested):
       if n not in owners:fail('Vendor load-list module missing from graph: '+n)
       for dep in owners[n]:
        if dep in builtin:continue
        provider=name_map[dep]
        if provider in wanted['system_dlkm']:
         if provider not in system_requested or dep in blocklist:fail('Vendor consumer requires an unrequested or blocked system provider: '+n+' -> '+provider)
         cross.append({'consumer':n,'provider':provider,'phase':'system before vendor; job success unverified'})
        elif provider not in wanted['vendor_dlkm']:
         if provider not in boot_early:fail('Vendor consumer requires a boot provider outside first-stage closure: '+n+' -> '+provider)
         cross.append({'consumer':n,'provider':provider,'phase':'vendor_boot first stage; runtime success unverified'})
      # Keep candidate metadata with the images.
      (candidate/'metadata').mkdir();(candidate/'reports').mkdir();(candidate/'images').mkdir()
      env=os.environ.copy();env['PATH']=str(tools)+os.pathsep+env.get('PATH','')
      archive_script=P(__file__).resolve()
      filesystem_formats={}
      for part,(stockhash,capacity,salt,uuid) in STOCK.items():
       mount=tmp/('mount-'+part);mount.mkdir();archive=tmp/(part+'.tar');expected=candidate/'metadata'/(part+'-filesystem.json');stockimg=stock/(part+'.img');oldver=oldrelease if part=='system_dlkm' else '';newver=RELEASE if oldver else ''
       shell='set -eu; erofsfuse "$1" "$2" >/dev/null; trap \'fusermount3 -u "$2"\' EXIT; python3 "$3" erofs-archive archive "$2" "$4" "$5" "$6" "$7" "$8"'
       call(['unshare','-Ur','-m','bash','-c',shell,'_',stockimg,mount,archive_script,overlay/part,archive,expected,oldver,newver])
       img=candidate/'images'/(part+'.img')
       mkfs=['/usr/bin/mkfs.erofs','-b4096','-U',uuid,'-T0','--mkfs-time',
             '--preserve-mtime','-E^xattr-name-filter']
       stock_compression=['-zlz4hc,level=9','-C4096'] if part=='vendor_dlkm' else []
       call([*mkfs,*stock_compression,'--tar=f',img,archive],stdout=subprocess.DEVNULL)
       filesystem_formats[part]={'stock_style_bytes':img.stat().st_size,
                                 'compression':'lz4hc level 9, 4096-byte clusters' if part=='vendor_dlkm' else 'none'}
       if part=='vendor_dlkm' and img.stat().st_size>=capacity:
        img.unlink()
        call([*mkfs,'-zlz4hc,level=12','-C65536','--tar=f',img,archive],
             stdout=subprocess.DEVNULL)
        filesystem_formats[part]['compression']='lz4hc level 12, 65536-byte clusters; stock-style image exceeded active partition capacity'
       if img.stat().st_size>=capacity:fail('EROFS image exceeds partition capacity before AVB: '+part)
       call(['/usr/bin/fsck.erofs',img],stdout=subprocess.DEVNULL)
       # Preserve the selected firmware's footer parameters; current module payloads remain unsigned by AVB.
       avb_options,_=BOOT_HELPER['footer_options'](stockimg,part)
       cmd=['avbtool','add_hashtree_footer','--image',img,'--partition_size',capacity,'--partition_name',part,'--hash_algorithm','sha256','--block_size','4096','--fec_num_roots','2',*avb_options]
       call(cmd,env=env)
       if img.stat().st_size!=capacity:fail('Final image size does not match partition capacity: '+part)
       call(['avbtool','verify_image','--image',img],env=env)
       avbinfo=output(['avbtool','info_image','--image',img]);import re
       match=re.search(r'FEC offset:\s*(\d+).*?FEC size:\s*(\d+)',avbinfo,re.S)
       if not match or not re.search(r'^Algorithm:\s+NONE\s*$',avbinfo,re.M):fail('Invalid AVB FEC/algorithm metadata: '+part)
       fecoff,fecsize=map(int,match.groups());raw=img.read_bytes();fectarget=tmp/(part+'-fec-input');fectarget.write_bytes(raw[:fecoff]);fecout=tmp/(part+'-fec-output')
       call([tools/'fec','--encode','--roots','2',fectarget,fecout],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
       generated=fecout.read_bytes();header=struct.unpack('<LLLLLQ32s',generated[-60:])
       if header[0]!=0xfecfecfe or header[3]!=2 or header[4]!=fecsize or generated[:fecsize]!=raw[fecoff:fecoff+fecsize]:fail('FEC parity mismatch: '+part)
       shell='set -eu; erofsfuse "$1" "$2" >/dev/null; trap \'fusermount3 -u "$2"\' EXIT; python3 "$3" erofs-archive verify "$2" "$4" "$5" "$6" "$7" "$8"'
       call(['unshare','-Ur','-m','bash','-c',shell,'_',img,mount,archive_script,overlay/part,archive,expected,oldver,newver])
      result={'status':'DEVELOPMENT_AVB_ONLY; runtime loading unverified','kernel_image':str(image),'kernel_sha256':IMAGE,'module_symvers_sha256':sha(out/'Module.symvers'),'certificate_sha256':sha(cert),'firmware_android_version':a.android_version,'firmware_input_hashes':{part:STOCK[part][0] for part in STOCK},'native_modules':{n:{**provenance[n],**built[n]} for n in sorted(built)},'images':{part:{'sha256':sha(candidate/'images'/(part+'.img')),'size':(candidate/'images'/(part+'.img')).stat().st_size,'capacity':STOCK[part][1]} for part in STOCK},'filesystem_formats':filesystem_formats,'cross_partition_dependencies':cross,'wlan_control':'Kiwi recorded build command defines WLAN_CTRL_NAME=wlan; module contains control-device registration strings','loader':'CTWO load lists with selected-firmware blocklists; cross-partition runtime availability remains unverified','avb':'NONE footers self-verify; stock root vbmeta does not authenticate changed payloads'}
      (candidate/'manifest.json').write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n')
      for part in STOCK:shutil.copyfile(candidate/'images'/(part+'.img'),dest/(part+'.img'))
      shutil.copyfile(candidate/'manifest.json',dest/'dlkm-manifest.json')
     print('[ok] system_dlkm.img',flush=True)
     print('[ok] vendor_dlkm.img',flush=True)
     print('Development DLKM images: stock vbmeta does not authenticate these payloads.',flush=True)
    return locals()


# ---- ctwo-merge-dtbs.py ----
def _merge_dtbs_namespace():

    # Copyright (c) 2020-2021, The Linux Foundation. All rights reserved.
    # Copyright (c) 2023 Qualcomm Innovation Center, Inc. All rights reserved.
    #
    # Redistribution and use in source and binary forms, with or without
    # modification, are permitted provided that the following conditions are
    # met:
    #     * Redistributions of source code must retain the above copyright
    #       notice, this list of conditions and the following disclaimer.
    #     * Redistributions in binary form must reproduce the above
    #       copyright notice, this list of conditions and the following
    #       disclaimer in the documentation and/or other materials provided
    #       with the distribution.
    #     * Neither the name of The Linux Foundation nor the names of its
    #       contributors may be used to endorse or promote products derived
    #       from this software without specific prior written permission.
    #
    # THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED
    # WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
    # MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT
    # ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
    # BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
    # CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
    # BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
    # WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
    # OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
    # IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

    import copy
    import graphlib
    import os
    import sys
    import subprocess
    import shutil
    from itertools import product, combinations_with_replacement, chain
    import logging
    import argparse

    def split_array(array, cells):
        """
    Helper function for parsing fdtget output
    """
        if array is None:
            return None
        assert (len(array) % cells) == 0
        return frozenset(tuple(array[i*cells:(i*cells)+cells]) for i in range(len(array) // cells))

    class DeviceTreeInfo(object):
        def __init__(self, plat, board, pmic, extra_ids=None):
            self.plat_id = plat
            self.board_id = board
            self.pmic_id = pmic
            self.extra_ids = extra_ids or {}

        def __str__(self):
            s = ""
            if self.plat_id is not None:
                s += " msm-id = <{}>;".format(" ".join(map(str, self.plat_id)))
            if self.board_id is not None:
                s += " board-id = <{}>;".format(" ".join(map(str, self.board_id)))
            if self.pmic_id is not None:
                s += " pmic-id = <{}>;".format(" ".join(map(str, self.pmic_id)))
            for extra_id, value in self.extra_ids.items():
                s += " {} = <{}>;".format(extra_id, " ".join(map(str, value or [])))
            return s.strip()

        def __repr__(self):
            return "<{} {}>".format(self.__class__.__name__, str(self))

        def has_any_properties(self):
            return any([
                self.plat_id,
                self.board_id,
                self.pmic_id,
                *self.extra_ids.values()
            ])

        def __sub__(self, other):
            """
        This devicetree has plat, board, and pmic id described like this:
        msm-id = <A>, <B>
        board-id = <c>, <d>
        pmic-id = <0, 1>

        Other has plat, board, pmic are:
        msm-id = <A>, <B>
        board-id = <c>
        pmic-id = <0>

        (self - other) will split self into a set of devicetrees with different identifers
        and meets the following requirements:
         - One of the devicetrees matches the IDs supported by other
         - The devices which self matches are still supported (through 1 or more extra devicetrees)
           by creating new devicetrees with different plat/board/pmic IDs
        """
            assert self.plat_id is None or isinstance(self.plat_id, (set, frozenset))
            assert self.board_id is None or isinstance(self.board_id, (set, frozenset))
            assert self.pmic_id is None or isinstance(self.pmic_id, (set, frozenset))
            for extra_id, value in self.extra_ids.items():
                assert value is None or isinstance(value, (set, frozenset))
            assert other in self

            new_plat = other.plat_id is not None and self.plat_id != other.plat_id
            new_board = other.board_id is not None and self.board_id != other.board_id
            new_pmic = other.pmic_id is not None and self.pmic_id != other.pmic_id
            new_extra_ids = {}
            for extra_id, value in self.extra_ids.items():
                new_extra_ids[extra_id] = other.extra_ids.get(extra_id) is not None and value != other.extra_ids.get(extra_id)

            res = set()
            # Create the devicetree that matches other exactly
            s = copy.deepcopy(self)
            if new_plat:
                s.plat_id = other.plat_id
            if new_board:
                s.board_id = other.board_id
            if new_pmic:
                s.pmic_id = other.pmic_id
            s.extra_ids.update({extra_id: other.extra_ids.get(extra_id) for extra_id in s.extra_ids if new_extra_ids.get(extra_id)})
            res.add(s)

            # now create the other possibilities by removing any combination of
            # other's plat, board, and/or pmic. Set logic (unique elemnts) handles
            # duplicate devicetrees IDs spit out by this loop
            for combo in combinations_with_replacement([True, False], 3 + len(self.extra_ids)):
                if not any((c and n) for (c, n) in zip(combo, (new_plat, new_board, new_pmic) + tuple(new_extra_ids))):
                    continue
                s = copy.deepcopy(self)
                if combo[0] and new_plat:
                    s.plat_id -= other.plat_id
                if combo[1] and new_board:
                    s.board_id -= other.board_id
                if combo[2] and new_pmic:
                    s.pmic_id -= other.pmic_id
                for i, extra_id in enumerate(new_extra_ids):
                    if combo[3 + i] and new_extra_ids[extra_id]:
                        s.extra_ids[extra_id] -= other.extra_ids.get(extra_id)
                res.add(s)
            return res

        def __hash__(self):
            # Hash should only consider msm-id/board-id/pmic-id/extra ids
            return hash((self.plat_id, self.board_id, self.pmic_id) + tuple(self.extra_ids.values()))

        def __and__(self, other):
            s = copy.deepcopy(self)
            for prop in ['plat_id', 'board_id', 'pmic_id']:
                if getattr(self, prop) is None or getattr(other, prop) is None:
                    setattr(s, prop, None)
                else:
                    setattr(s, prop, getattr(self, prop) & getattr(other, prop))
            for extra_id in self.extra_ids:
                if self.extra_ids.get(extra_id) is None or other.extra_ids.get(extra_id) is None:
                    s.extra_ids[extra_id] = None
                else:
                    s.extra_ids[extra_id] = self.extra_ids.get(extra_id) & other.extra_ids.get(extra_id)
            return s

        @staticmethod
        def _do_equivalent(self_prop, other_prop):
            if other_prop is None:
                return True
            return self_prop == other_prop

        def __eq__(self, other):
            """
        Checks whether other plat_id, board_id, pmic_id matches either identically
        or because the property is none
        """
            if not isinstance(other, DeviceTreeInfo):
                return False
            if not other.has_any_properties():
                return False
            return (
                all(
                    DeviceTreeInfo._do_equivalent(getattr(self, p), getattr(other, p))
                    for p in ['plat_id', 'board_id', 'pmic_id']
                ) and all(
                    DeviceTreeInfo._do_equivalent(self.extra_ids.get(extra_id), other.extra_ids.get(extra_id))
                    for extra_id in self.extra_ids
                )
            )

        @staticmethod
        def _do_gt(self_prop, other_prop):
            # if either property doesn't exist, it could merge in ABL
            if self_prop is None or other_prop is None:
                return True
            # convert to iterable for convenience of below check
            if isinstance(other_prop, tuple):
                # if this property is all 0s, ABL coud match with anything on other
                other_prop = [other_prop]
            assert hasattr(other_prop, '__iter__')
            if len(other_prop) == 1 and all(p == 0 for p in next(iter(other_prop))):
                return True
            # Test if this property intersects with other property
            if hasattr(self_prop, '__contains__') and not isinstance(self_prop, tuple):
                return any(p in self_prop for p in other_prop)
            else:
                return self_prop in other_prop

        def __gt__(self, other):
            """
        Test if other is a more specific devicetree for self

        This is used to test whether other devicetree applies to self by ABL matching rules
        """
            if not isinstance(other, DeviceTreeInfo):
                return False
            if not other.has_any_properties():
                return False
            return (
                all(
                    DeviceTreeInfo._do_gt(getattr(self, p), getattr(other, p))
                    for p in ['plat_id', 'board_id', 'pmic_id']
                ) and all(
                    DeviceTreeInfo._do_gt(self.extra_ids.get(extra_id), other.extra_ids.get(extra_id))
                    for extra_id in self.extra_ids
                )
            )


        @staticmethod
        def _do_contains(self_prop, other_prop):
            # if other property doesn't exist, it can apply here
            if other_prop is None:
                return True
            # if self and other are sets, use "issubset". Handle special case where other set is
            # empty, in which case they aren't compatible because other_prop should be None
            if isinstance(self_prop, (set, frozenset)) and isinstance(other_prop, (set, frozenset)):
                return len(other_prop) > 0 and other_prop.issubset(self_prop)
            # unpack to one item for convience of below check
            if hasattr(other_prop, '__len__') and not isinstance(other_prop, tuple):
                if len(other_prop) == 1:
                    other_prop = next(iter(other_prop))
            # if this is a single value (tuple), not a list of them, other needs to match exactly
            if isinstance(self_prop, tuple):
                return self_prop == other_prop
            # otherwise, use contains if possible (e.g. list or set of tuples)
            if hasattr(self_prop, '__contains__'):
                return other_prop in self_prop
            return False

        def __contains__(self, other):
            """
        Test if other devicetree covers this devicetree. That is, the devices other devicetree
        matches is a subset of the devices this devicetree matches
        """
            if not isinstance(other, DeviceTreeInfo):
                return False
            if not other.has_any_properties():
                return False
            return (
                all(
                    DeviceTreeInfo._do_contains(getattr(self, p), getattr(other, p))
                    for p in ['plat_id', 'board_id', 'pmic_id']
                ) and all(
                    DeviceTreeInfo._do_contains(self.extra_ids.get(extra_id), other.extra_ids.get(extra_id))
                    for extra_id in self.extra_ids
                )
            )

    class DeviceTree(DeviceTreeInfo):
        EXTRA_KEYS = (
            ('oplus,hw-id', 1),
            ('oplus,project-id', 1),
            ('qcom,oem-id', 1),
            ('xiaomi,miboard-id', 2),
        )

        def __init__(self, filename):
            self.filename = filename
            logging.debug('Initializing new DeviceTree: {}'.format(os.path.basename(filename)))
            msm_id = split_array(self.get_prop('/', 'qcom,msm-id', check_output=False), 2)
            board_id = split_array(self.get_prop('/', 'qcom,board-id', check_output=False), 2)
            # default pmic-id-size is 4
            pmic_id_size = self.get_prop('/', 'qcom,pmic-id-size', check_output=False) or 4
            pmic_id = split_array(self.get_prop('/', 'qcom,pmic-id', check_output=False), pmic_id_size)

            extra_ids = {}
            for key, cells in self.EXTRA_KEYS:
                prop = self.get_prop('/', key, check_output=False)
                if prop is None:
                    continue
                if isinstance(prop, int):
                    prop = [prop]
                extra_ids[key] = split_array(prop, cells)

            super().__init__(msm_id, board_id, pmic_id, extra_ids)

            if not self.has_any_properties():
                logging.warning('{} has no properties and may match with any other devicetree'.format(os.path.basename(self.filename)))

        def list_props(self, node):
            r = subprocess.run(["fdtget", "-p", self.filename, node],
                check=False, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if r.returncode != 0:
                return []
            out = r.stdout.decode("utf-8").strip()
            return out.splitlines()[:-1]

        def get_prop(self, node, property, prop_type='i', check_output=True):
            r = subprocess.run(["fdtget", "-t", prop_type, self.filename, node, property],
                check=check_output, stdout=subprocess.PIPE,
                stderr=None if check_output else subprocess.DEVNULL)
            if r.returncode != 0:
                return None
            out = r.stdout.decode("utf-8").strip()

            out_array = None
            if prop_type[-1] == 'i' or prop_type[-1] == 'u':
                out_array = [int(e) for e in out.split(' ')]
            if prop_type[-1] == 'x':
                out_array = [int(e, 16) for e in out.split(' ')]
            if out_array is not None:
                if len(out_array) == 0:
                    return None
                if len(out_array) == 1:
                    return out_array[0]
                return out_array

            return out

        def __str__(self):
            return "[{}] {}".format(os.path.basename(self.filename), super().__str__())

    class InnerMergedDeviceTree(DeviceTreeInfo):
        """
    InnerMergedDeviceTree is an actual representation of a merged devicetree.
    It has a platform, board, and pmic ID, the "base" devicetree, and some set of add-on
    devicetrees
    """
        def __init__(self, filename, plat_id, board_id, pmic_id, extra_ids=None, techpacks=None):
            self.base = filename
            # All inner merged device trees start with zero techpacks
            self.techpacks = techpacks or []
            super().__init__(plat_id, board_id, pmic_id, extra_ids)

        def try_add(self, techpack):
            if not isinstance(techpack, DeviceTree):
                raise TypeError("{} is not a DeviceTree object".format(repr(techpack)))
            intersection = techpack & self
            if intersection in self:
                self.techpacks.append(intersection)
                logging.debug('Appended after intersection: {}'.format(repr(self)))
                return True
            return False

        def save(self, name=None, out_dir='.'):
            if name is None:
                name = self.get_name()

            logging.info('Saving to: {}'.format(name))
            out_file = os.path.join(out_dir, name)
            ext = os.path.splitext(os.path.basename(self.base))[1]

            # This check might fail in future if we get into an edge case
            # when splitting the base devicetree into multiple merged DTs
            assert not os.path.exists(out_file), "Cannot overwrite: {}".format(out_file)

            if len(self.techpacks) == 0:
                cmd = ['cp', self.base, out_file]
            else:
                if ext == '.dtb':
                    cmd = ['fdtoverlay']
                else:
                    cmd = ['fdtoverlaymerge']
                cmd.extend(['-i', self.base])
                cmd.extend([tp.filename for tp in self.techpacks])
                cmd.extend(['-o', out_file])

            logging.debug(' {}'.format(' '.join(cmd)))
            subprocess.run(cmd, check=True)

            if self.plat_id:
                plat_iter = self.plat_id if isinstance(self.plat_id, tuple) else chain.from_iterable(self.plat_id)
                cmd = ['fdtput', '-t', 'i', out_file, '/', 'qcom,msm-id'] + list(map(str, plat_iter))
                logging.debug('  {}'.format(' '.join(cmd)))
                subprocess.run(cmd, check=True)

            if self.board_id:
                board_iter = self.board_id if isinstance(self.board_id, tuple) else chain.from_iterable(self.board_id)
                cmd = ['fdtput', '-t', 'i', out_file, '/', 'qcom,board-id'] + list(map(str, board_iter))
                logging.debug('  {}'.format(' '.join(cmd)))
                subprocess.run(cmd, check=True)

            if self.pmic_id:
                pmic_iter = self.pmic_id if isinstance(self.pmic_id, tuple) else chain.from_iterable(self.pmic_id)
                cmd = ['fdtput', '-t', 'i', out_file, '/', 'qcom,pmic-id'] + list(map(str, pmic_iter))
                logging.debug('  {}'.format(' '.join(cmd)))
                subprocess.run(cmd, check=True)

            for extra_id, value in self.extra_ids.items():
                if value:
                    board_iter = value if isinstance(value, tuple) else chain.from_iterable(value)
                    cmd = ['fdtput', '-t', 'i', out_file, '/', extra_id] + list(map(str, board_iter))
                    logging.debug('  {}'.format(' '.join(cmd)))
                    subprocess.run(cmd, check=True)

            return DeviceTree(out_file)

        def get_name(self):
            ext = os.path.splitext(os.path.basename(self.base))[1]
            base_parts = self.filename_to_parts(self.base)
            name_hash = hex(hash(self))
            name = '-'.join(chain.from_iterable([base_parts] + [self.filename_to_parts(tp.filename, ignored_parts=base_parts) for tp in self.techpacks]))
            final_name = '-'.join([name, name_hash]) + ext
            return final_name

        @staticmethod
        def filename_to_parts(name, ignored_parts=[]):
            # Extract just the basename, with no suffix
            filename = os.path.splitext(os.path.basename(name))[0]
            parts = filename.split('-')
            return [part for part in parts if part not in ignored_parts]

        def __str__(self):
            return "[{} + {{{}}}] {}".format(os.path.basename(self.base), " ".join(os.path.basename(t.filename) for t in self.techpacks), super().__str__())

    class MergedDeviceTree(object):
        def __init__(self, other):
            self.merged_devicetrees = {InnerMergedDeviceTree(other.filename, other.plat_id, other.board_id, other.pmic_id, other.extra_ids)}

        def merged_dt_try_add(self, techpack):
            did_add = False
            for mdt in self.merged_devicetrees.copy():
                logging.debug('{}'.format(repr(mdt)))
                # techpack and kernel devicetree need only to overlap in order to merge,
                # and not match exactly. Think: venn diagram.
                # Need 2 things: The devicetree part that applies to
                # both kernel and techpack intersection = (techpack & mdt)
                # and the part that applies only to kernel difference = (mdt - intersection)
                # Note that because devicetrees are "multi-dimensional", doing (mdt - intersection)
                # may result in *multiple* devicetrees

                # techpack may apply to a superset of devices the mdt applies to
                # reduce the techpack to just the things mdt has:
                intersection = techpack & mdt
                if intersection not in mdt:
                    continue
                logging.debug('Found intersection!')

                # mdt may apply to a superset of devices the techpack DT applies to
                # (mdt - intersection) splits mdt into appropriate number of devicetrees
                # such that we can apply techpack onto one of the resulting DTs in the
                # difference
                difference = mdt - intersection
                if len(difference) > 1:
                    logging.debug('Splitting {}'.format(mdt))
                    logging.debug('because {}'.format(techpack))
                    self.merged_devicetrees.remove(mdt)
                    self.merged_devicetrees.update(difference)

            for mdt in self.merged_devicetrees:
                if mdt.try_add(techpack):
                    did_add = True
            return did_add


        def save(self, out_dir):
            assert len(self.merged_devicetrees) > 0
            if len(self.merged_devicetrees) == 1:
                name = os.path.basename(next(iter(self.merged_devicetrees)).base)
            else:
                name = None
            for mdt in self.merged_devicetrees:
                yield mdt.save(name, out_dir)

    def create_adjacency(devicetrees):
        graph = {}
        symbol_map = {}

        for dt in devicetrees:
            for symbol in dt.list_props('/__symbols__'):
                symbol_map.setdefault(symbol, []).append(dt)

        for dt in devicetrees:
            graph[dt.filename] = set()

            for fixup in dt.list_props('/__fixups__'):
                if fixup not in symbol_map:
                    continue

                for symbol_dt in symbol_map[fixup]:
                    if dt == symbol_dt:
                        graph[dt.filename].add(symbol_dt)

        return graph

    def parse_dt_files(dt_folder):
        devicetrees = []
        for root, dirs, files in os.walk(dt_folder):
            for filename in files:
                if os.path.splitext(filename)[1] not in ['.dtb', '.dtbo']:
                    continue
                filepath = os.path.join(root, filename)
                devicetrees.append(DeviceTree(filepath))
        return devicetrees

    def parse_tech_dt_files(dt_folder):
        devicetrees = parse_dt_files(dt_folder)
        graph = create_adjacency(devicetrees)
        order = graphlib.TopologicalSorter(graph).static_order()
        order_index = {node: i for i, node in enumerate(order)}
        devicetrees.sort(key=lambda dt: order_index[dt.filename])
        return devicetrees

    def main():

        parser = argparse.ArgumentParser(description='Merge devicetree blobs of techpacks with Kernel Platform SoCs')
        parser.add_argument('-b', '--base', required=True, help="Folder containing base DTBs from Kernel Platform output")
        parser.add_argument('-t', '--techpack', required=True, help="Folder containing techpack DLKM DTBOs")
        parser.add_argument('-o', '--out', required=True, help="Output folder where merged DTBs will be saved")
        parser.add_argument('--loglevel', choices=['debug', 'info', 'warn', 'error'], default='info', help="Set loglevel to see debug messages")

        args = parser.parse_args()

        logging.basicConfig(level=args.loglevel.upper(), format='%(levelname)s: %(message)s'.format(os.path.basename(sys.argv[0])))

        # 1. Parse the devicetrees -- extract the device info (msm-id, board-id, pmic-id)
        logging.info('Parsing base dtb files from {}'.format(args.base))
        bases = parse_dt_files(args.base)
        all_bases = '\n'.join(list(map(lambda x: str(x), bases)))
        logging.info('Parsed bases: \n{}'.format(all_bases))

        logging.info('Parsing techpack dtb files from {}'.format(args.techpack))
        techpacks = parse_tech_dt_files(args.techpack)
        all_techpacks = '\n'.join(list(map(lambda x: str(x), techpacks)))
        logging.info('Parsed techpacks: \n{}'.format(all_techpacks))

        # 2.1: Create an intermediate representation of the merged devicetrees, starting with the base
        merged_devicetrees = list(map(lambda dt: MergedDeviceTree(dt), bases))
        # 2.2: Try to add techpack devicetree to each base DT
        for techpack in techpacks:
            logging.debug('Trying to add techpack: {}'.format(techpack))
            did_add = False
            for dt in merged_devicetrees:
                if dt.merged_dt_try_add(techpack):
                    did_add = True
            if not did_add:
                logging.warning('Could not apply {} to any devicetrees'.format(techpack))

        final_inner_merged_dts = '\n'.join(list(str(mdt.merged_devicetrees) for mdt in merged_devicetrees))
        logging.info('Final Inner Merged Devicetrees: \n{}'.format(final_inner_merged_dts))

        created = []
        # 3. Save the deviectrees to real files
        for dt in merged_devicetrees:
            created.extend(dt.save(args.out))

        # 4. Try to apply merged DTBOs onto merged DTBs, when appropriate
        #    This checks that DTBOs and DTBs generated by merge_dtbs.py can be merged by bootloader
        #    at runtime.
        for base, dtbo in product(created, created):
            if os.path.splitext(base.filename)[1] != '.dtb' or os.path.splitext(dtbo.filename)[1] != '.dtbo':
                continue
            # See DeviceTreeInfo.__gt__; this checks whether dtbo is more specific than the base
            if dtbo > base:
                cmd = ['ufdt_apply_overlay', base.filename, dtbo.filename, '/dev/null']
                logging.debug(' '.join(cmd))
                subprocess.run(cmd, check=True)

    return locals()


# ---- ctwo-erofs-archive.py ----
def _erofs_archive_command():
    """Create and verify an EROFS archive with current modules and selected firmware metadata."""
    import hashlib,json,os,pathlib,stat,sys,tarfile
    mode,root,overlay,archive,expected,oldrelease,newrelease=sys.argv[1:]
    root=pathlib.Path(root);overlay=pathlib.Path(overlay);archive=pathlib.Path(archive);expected=pathlib.Path(expected)
    def sha(p):
     h=hashlib.sha256()
     with p.open('rb') as f:
      for b in iter(lambda:f.read(1048576),b''):h.update(b)
     return h.hexdigest()
    def details(p):
     st=p.lstat();r={'mode':stat.S_IMODE(st.st_mode),'uid':st.st_uid,'gid':st.st_gid,'type':stat.S_IFMT(st.st_mode),'xattrs':{k:os.getxattr(p,k,follow_symlinks=False).decode('utf-8') for k in os.listxattr(p,follow_symlinks=False)}}
     if p.is_symlink():r['link']=os.readlink(p)
     elif p.is_file():r['sha256']=sha(p)
     return r
    def remap(name):
     old='lib/modules/'+oldrelease
     return ('lib/modules/'+newrelease+name[len(old):]) if oldrelease and (name==old or name.startswith(old+'/')) else name
    if mode=='archive':
     found={}; paths=[root]+sorted(root.rglob('*'))
     with tarfile.open(archive,'w',format=tarfile.PAX_FORMAT,dereference=False) as tar:
      for p in paths:
       old='.' if p==root else p.relative_to(root).as_posix();name=remap(old);info=details(p);src=p
       if oldrelease and p.is_symlink() and oldrelease in info.get('link',''):raise SystemExit('Release-specific stock symlink requires review: '+old)
       if p.is_file() and not p.is_symlink():
        target=overlay/name
        if target.is_file():src=target;info['sha256']=sha(src)
        elif name.endswith('.ko') or (p.name.startswith('modules.') and p.name!='modules.blocklist'):
         continue
       item=tar.gettarinfo(str(p),arcname=name);item.pax_headers.update({'SCHILY.xattr.'+k:v for k,v in info['xattrs'].items()})
       if item.isfile():
        item.size=src.stat().st_size
        with src.open('rb') as f:tar.addfile(item,f)
       else:tar.addfile(item)
       if name in found:raise SystemExit('Duplicate destination path: '+name)
       found[name]=info
      # New paths inherit the metadata of an equivalent file in this firmware partition.
      module_template=next(root.rglob('*.ko'),None)
      if module_template is None:raise SystemExit('Firmware DLKM has no module metadata template')
      metadata_template=next(root.rglob('modules.dep'),None)
      directory_template=root/'lib/modules'
      if not directory_template.is_dir():raise SystemExit('Missing firmware module directory')
      for src in sorted(overlay.rglob('*'),key=lambda p:(len(p.relative_to(overlay).parts),p.as_posix())):
       name=src.relative_to(overlay).as_posix()
       if name in found:continue
       for parent in reversed(list(pathlib.PurePosixPath(name).parents)[:-1]):
        key=parent.as_posix()
        if key in found or key=='.':continue
        directory=tar.gettarinfo(str(directory_template),arcname=key)
        info=details(directory_template)
        directory.pax_headers.update({'SCHILY.xattr.'+k:v for k,v in info['xattrs'].items()})
        tar.addfile(directory);found[key]=info
       if src.is_dir():
        directory=tar.gettarinfo(str(directory_template),arcname=name)
        info=details(directory_template)
        directory.pax_headers.update({'SCHILY.xattr.'+k:v for k,v in info['xattrs'].items()})
        tar.addfile(directory);found[name]=info
        continue
       template=module_template if name.endswith('.ko') else metadata_template
       if template is None:raise SystemExit('Missing filesystem metadata template: '+name)
       info=details(template);info['sha256']=sha(src)
       item=tar.gettarinfo(str(template),arcname=name)
       item.pax_headers.update({'SCHILY.xattr.'+k:v for k,v in info['xattrs'].items()})
       item.size=src.stat().st_size
       with src.open('rb') as f:tar.addfile(item,f)
       found[name]=info
     expected.write_text(json.dumps(found,indent=2,sort_keys=True)+'\n')
     print(f'[ok] EROFS archive: {len(found)} entries')
    elif mode=='verify':
     want=json.loads(expected.read_text());got={('.' if p==root else p.relative_to(root).as_posix()):details(p) for p in [root]+sorted(root.rglob('*'))}
     if got!=want:
      for k in sorted(set(got)|set(want)):
       if got.get(k)!=want.get(k):print('MISMATCH',k,got.get(k),want.get(k),file=sys.stderr)
      raise SystemExit('EROFS content or metadata mismatch')
     print(f'[ok] EROFS metadata: {len(got)} entries')
    else:raise SystemExit('Unknown mode')


# ---- ctwo-dev-vbmeta.py ----
def _dev_vbmeta_command():
    """Create an unsigned flag-1 development vbmeta, preserving stock descriptors."""
    import argparse, hashlib, pathlib, struct, subprocess, tempfile

    p = argparse.ArgumentParser()
    p.add_argument('--stock', required=True, type=pathlib.Path)
    p.add_argument('--output', required=True, type=pathlib.Path)
    a = p.parse_args()
    stock = a.stock.read_bytes()
    if hashlib.sha256(stock).hexdigest() not in {
        '6390f95382c24a8d881c155df72adabf114e1158fc84075d2170630b8e63d026',
        '58c35ceefac1467e83e8cbef8e9ff6222cd34e563ed3fd22948d6a431c7519de',
    }:
        raise SystemExit('Stock vbmeta hash mismatch')
    if a.output.exists():
        raise SystemExit('Output already exists')
    rollback = struct.unpack_from('>Q', stock, 112)[0]
    location = struct.unpack_from('>I', stock, 124)[0]

    def descriptors(b):
        if b[:4] != b'AVB0':
            raise ValueError('Invalid vbmeta header')
        auth = struct.unpack_from('>Q', b, 12)[0]
        offset, size = struct.unpack_from('>QQ', b, 96)
        start = 256 + auth + offset
        if start + size > len(b):
            raise ValueError('Invalid descriptor bounds')
        return start, size

    with tempfile.TemporaryDirectory(dir=a.output.parent) as td:
        candidate = pathlib.Path(td) / 'vbmeta.img'
        subprocess.run(['avbtool', 'make_vbmeta_image', '--include_descriptors_from_image', str(a.stock), '--algorithm', 'NONE', '--flags', '1', '--rollback_index', str(rollback), '--rollback_index_location', str(location), '--padding_size', str(len(stock)), '--output', str(candidate)], check=True)
        data = bytearray(candidate.read_bytes())
        src, n = descriptors(stock)
        dst, m = descriptors(data)
        if n != m or len(data) != len(stock):
            raise SystemExit('Unexpected descriptor or image size')
        data[dst:dst+m] = stock[src:src+n]
        candidate.write_bytes(data)
        if (data[dst:dst+m] != stock[src:src+n] or
                struct.unpack_from('>Q', data, 12)[0] != 0 or
                struct.unpack_from('>I', data, 28)[0] != 0 or
                struct.unpack_from('>Q', data, 112)[0] != rollback or
                struct.unpack_from('>I', data, 120)[0] != 1 or
                struct.unpack_from('>I', data, 124)[0] != location):
            raise SystemExit('Development vbmeta header or descriptors differ from request')
        info = subprocess.check_output(['avbtool', 'info_image', '--image', str(candidate)], text=True)
        if 'Algorithm:                NONE' not in info or 'Flags:                    1' not in info:
            raise SystemExit('Unexpected candidate AVB metadata')
        with a.output.open('xb') as out:
            out.write(data)
    print('[ok] unsigned development vbmeta:', a.output)
    print('Bootloader acceptance is unverified.')


def _boot_command():
    _boot_namespace()["main"]()


def _dlkm_command():
    _dlkm_namespace()["main"]()


def _merge_dtbs_command():
    _merge_dtbs_namespace()["main"]()


if __name__ == '__main__':
    main()
