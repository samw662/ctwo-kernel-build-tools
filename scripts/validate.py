#!/usr/bin/env python3
"""CTWO build provenance and release validation entry points."""
import json
import sys
from pathlib import Path

# ---- ctwo-build-provenance.py ----
"""Record the validated native build inputs expected by the ctwo packagers."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import os

os.environ['GIT_OPTIONAL_LOCKS'] = '0'

FILES = ('arch/arm64/boot/Image', 'vmlinux', '.config', 'Module.symvers',
         'include/generated/utsrelease.h',
         'certs/signing_key.x509')
EXCLUDED_DIRS = {'dlkm-staging', 'wlan-staging', 'avb-development'}
PIPELINE_FILES = ('build.sh', 'scripts/package.py', 'scripts/validate.py',
                  'scripts/config.json', 'scripts/ctwo-external-modules.mk')

def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()

def pipeline_snapshot(root):
    return {name: sha(root / name) for name in PIPELINE_FILES}

def verify_pipeline(out, root):
    recorded = json.loads((out / 'ctwo-build-provenance.json').read_text())['pipeline_inputs']
    manifest = out / 'ctwo-pipeline-inputs.json'
    if not manifest.is_file() or manifest.is_symlink():
        raise SystemExit('Missing or unsafe external build pipeline manifest')
    archived = json.loads(manifest.read_text())
    if recorded != archived or recorded != pipeline_snapshot(root):
        raise SystemExit('External build pipeline differs from recorded build')
    for archived_name, source_name in (('ctwo-build-wrapper-at-build.sh', 'build.sh'),
                                       ('ctwo-config-at-build.json', 'scripts/config.json')):
        archived_path = out / archived_name
        if not archived_path.is_file() or archived_path.is_symlink() or sha(archived_path) != recorded[source_name]:
            raise SystemExit('Archived packaging input changed: ' + archived_name)
    return recorded

def run(*args, **kwargs):
    return subprocess.check_output(args, **kwargs).strip()

def source_snapshot(source, staged, replacements=None):
    head = run('git', '-C', str(source), 'rev-parse', 'HEAD', text=True)
    paths, submodules = set(), {}
    dirty = False

    def scan(repo, prefix=b''):
        nonlocal dirty
        def git(*args):
            return subprocess.check_output(['git', '-C', str(repo), *args])
        dirty |= bool(git('status', '--porcelain=v1', '--untracked-files=normal'))
        for entry in git('ls-files', '--stage', '-z').split(b'\0'):
            if not entry:
                continue
            info, name = entry.split(b'\t', 1)
            rel = prefix + name
            if info.split()[0] == b'160000':
                child = repo / os.fsdecode(name)
                child_head = run('git', '-C', str(child), 'rev-parse', '--show-toplevel', text=True)
                if Path(child_head).resolve() != child.resolve():
                    raise SystemExit('Submodule checkout missing: ' + os.fsdecode(rel))
                submodules[os.fsdecode(rel)] = {
                    'head': run('git', '-C', str(child), 'rev-parse', 'HEAD', text=True),
                    'describe': run('git', '-C', str(child), 'describe', '--tags', '--always', '--dirty', text=True),
                    'commits': run('git', '-C', str(child), 'rev-list', '--count', 'HEAD', text=True),
                }
                scan(child, rel + b'/')
            else:
                paths.add(rel)
        paths.update(prefix + name for name in git('ls-files', '-z', '--others', '--exclude-standard').split(b'\0')
                     if name)

    scan(source)
    digest = hashlib.sha256()
    for raw in sorted(paths):
        rel = os.fsdecode(raw)
        path = (replacements or {}).get(rel, staged / rel)
        digest.update(len(raw).to_bytes(8, 'big') + raw)
        if path.is_symlink():
            value = os.fsencode(os.readlink(path))
            digest.update(b'L' + len(value).to_bytes(8, 'big') + value)
        elif path.is_file():
            digest.update(b'F' + bytes.fromhex(sha(path)))
        elif not path.exists():
            digest.update(b'D')
        else:
            raise SystemExit('Unexpected source entry: ' + rel)
    return {'source_head': head, 'source_dirty': dirty,
            'source_sha256': digest.hexdigest(), 'source_submodules': submodules}

def provenance_main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--build-log', type=Path)
    parser.add_argument('--snapshot', type=Path, required=True)
    parser.add_argument('--pipeline-inputs', type=Path)
    args = parser.parse_args()
    source, out = args.source.resolve(), args.out.resolve()
    target = out / 'ctwo-build-provenance.json'
    if target.exists() or out == source or source in out.parents:
        raise SystemExit('Refusing existing provenance or output inside source')
    snapshot = json.loads(args.snapshot.read_text())
    if source_snapshot(source, source) != snapshot:
        raise SystemExit('Source changed after staging; refusing to record build')
    pipeline = None
    if args.pipeline_inputs:
        pipeline = json.loads(args.pipeline_inputs.read_text())
        if pipeline != pipeline_snapshot(Path(__file__).resolve().parents[1]):
            raise SystemExit('External build pipeline changed during compilation')
    files = {}
    for name in FILES:
        path = out / name
        if not path.is_file() or path.is_symlink():
            raise SystemExit('Missing or unsafe build artifact: ' + name)
        files[name] = sha(path)
    uts = re.fullmatch(r'#define UTS_RELEASE "([^"]+)"\s*', (out / 'include/generated/utsrelease.h').read_text())
    if not uts or not uts.group(1).startswith('6.1.182'):
        raise SystemExit('Unexpected built kernel release')
    release = uts.group(1)
    modules = {}
    for path in out.rglob('*.ko'):
        relative = path.relative_to(out)
        if path.is_symlink() or EXCLUDED_DIRS.intersection(relative.parts) or any(part.startswith('.wlan-check.') for part in relative.parts):
            continue
        if path.name in modules:
            raise SystemExit('Duplicate build module: ' + path.name)
        vermagic = run('modinfo', '-F', 'vermagic', str(path), text=True)
        if not vermagic.startswith(release + ' '):
            raise SystemExit('Wrong module vermagic: ' + str(relative))
        modules[path.name] = (relative.as_posix(), sha(path))
    if not modules:
        raise SystemExit('No kernel modules were built')
    key = out / 'certs/signing_key.pem'
    if not key.is_file() or key.is_symlink() or key.stat().st_mode & 0o077:
        raise SystemExit('Private module signing key is missing or too permissive')
    public = run('openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER')
    pem = run('openssl', 'x509', '-inform', 'DER', '-in', str(out/'certs/signing_key.x509'), '-pubkey', '-noout')
    certificate_public = subprocess.run(['openssl', 'pkey', '-pubin', '-outform', 'DER'], input=pem, stdout=subprocess.PIPE, check=True).stdout
    if public != certificate_public:
        raise SystemExit('Private module signing key does not match build certificate')
    document = {**snapshot, 'source_build_log': str(args.build_log) if args.build_log else None,
                'files': files, 'modules': {path: digest for path, digest in sorted(modules.values())}}
    if pipeline is not None:
        document['pipeline_inputs'] = pipeline
    with target.open('x') as stream:
        json.dump(document, stream, indent=2)
        stream.write('\n')
    target.chmod(0o600)
    print(f'Recorded {len(modules)} modules in {target}')


# ---- ctwo-system-dlkm-gate.py ----
def _gate_namespace():
    """Validate a CTWO release against its current build and selected firmware."""
    import argparse,hashlib,json,pathlib,re,struct,subprocess,sys,tempfile
    P=pathlib.Path
    CAP={'boot':100663296,'vendor_boot':100663296,'system_dlkm':11849728,'vendor_dlkm':25669632}
    VBMETA={'16':'6390f95382c24a8d881c155df72adabf114e1158fc84075d2170630b8e63d026','17':'58c35ceefac1467e83e8cbef8e9ff6222cd34e563ed3fd22948d6a431c7519de'}
    def check(condition,message):
     if not condition:raise SystemExit(message)
    def sha(path):
     h=hashlib.sha256()
     with path.open('rb') as f:
      for chunk in iter(lambda:f.read(1048576),b''):h.update(chunk)
     return h.hexdigest()
    def output(*args):return subprocess.check_output([str(x) for x in args],text=True)
    def sha_bytes(data):return hashlib.sha256(data).hexdigest()
    def vbmeta_data(path):
     b=path.read_bytes();check(len(b)>=256 and b[:4]==b'AVB0','Invalid vbmeta header: '+str(path))
     auth=struct.unpack_from('>Q',b,12)[0];offset,size=struct.unpack_from('>QQ',b,96);start=256+auth+offset
     check(start+size<=len(b),'Invalid vbmeta descriptor bounds: '+str(path))
     return b, b[start:start+size]
    def descriptors(path):
     result={}
     for block in re.split(r'(?=    (?:Hash|Hashtree) descriptor:)',output('avbtool','info_image','--image',path)):
      part=re.search(r'Partition Name:\s+(\S+)',block)
      if not part:continue
      size=re.search(r'Image Size:\s+(\d+) bytes',block)
      digest=re.search(r'(?:Root )?Digest:\s+([0-9a-f]+)',block)
      if size and digest:result[part.group(1)]={'size':int(size.group(1)),'digest':digest.group(1)}
     return result
    def main():
     ap=argparse.ArgumentParser()
     for name in ('out','firmware','release'):ap.add_argument('--'+name,required=True)
     ap.add_argument('--vbmeta-stock',required=True,type=P)
     ap.add_argument('--android-version',required=True,choices=VBMETA)
     a=ap.parse_args();out,firmware,release=map(P,(a.out,a.firmware,a.release))
     from package import _boot_namespace, CONFIG
     helper=_boot_namespace()
     selected=helper['firmware_inputs'](a.android_version,firmware)
     layout=CONFIG['module_layout']
     prov=json.loads((out/'ctwo-build-provenance.json').read_text())
     verify_pipeline(out, P(__file__).resolve().parents[1])
     uts=re.fullmatch(r'#define UTS_RELEASE "([^"]+)"\s*',(out/'include/generated/utsrelease.h').read_text())
     check(bool(uts),'Missing built kernel release');kernel_release=uts.group(1)
     for rel,digest in prov['files'].items():check(sha(out/rel)==digest,'Current build changed: '+rel)
     for rel,digest in prov['modules'].items():check(sha(out/rel)==digest,'Current module changed: '+rel)
     check(sha(a.vbmeta_stock)==VBMETA[a.android_version] and
           str(a.vbmeta_stock.resolve())==str(P(selected['vbmeta']['path']).resolve()),
           'Selected Android vbmeta changed')
     original,orig_desc=vbmeta_data(a.vbmeta_stock);candidate,new_desc=vbmeta_data(release/'vbmeta.img')
     check(orig_desc==new_desc and len(original)==len(candidate),'Vbmeta descriptors or image size changed')
     check(struct.unpack_from('>I',candidate,28)[0]==0 and struct.unpack_from('>Q',candidate,12)[0]==0 and struct.unpack_from('>I',candidate,120)[0]==1,'Vbmeta algorithm or flags incorrect')
     check(candidate[112:120]==original[112:120] and candidate[124:128]==original[124:128],'Vbmeta rollback metadata changed')
     info=output('avbtool','info_image','--image',release/'vbmeta.img')
     check(bool(re.search(r'^Algorithm:\s+NONE\s*$',info,re.M)) and bool(re.search(r'^Flags:\s+1\s*$',info,re.M)) and bool(re.search(r'^Rollback Index:\s+31\s*$',info,re.M)),'Invalid Android 17 development vbmeta')
     sizes=selected['partition_bytes']
     for part in ('boot','vendor_boot','dtbo','system_dlkm','vendor_dlkm'):
      image=release/(part+'.img');check(image.is_file() and 0<image.stat().st_size<=sizes[part],'Partition image size mismatch: '+part)
      output('avbtool','verify_image','--image',image)
     boot=json.loads((release/'boot-manifest.json').read_text())
     dlkm=json.loads((release/'dlkm-manifest.json').read_text())
     check(boot['firmware_android_version']==a.android_version and dlkm['firmware_android_version']==a.android_version,'Mixed firmware inputs')
     check(boot['firmware_inputs']==selected['images'],'Boot firmware provenance mismatch')
     check(boot['module_names']==sorted(layout['vendor_boot']['modules']),'First-stage module policy changed')
     check(boot['module_load']==layout['vendor_boot']['load'],'First-stage load policy changed')
     with tempfile.TemporaryDirectory(prefix='ctwo-release-gate-') as temp:
      temp=P(temp);parts={}
      for part in ('system_dlkm','vendor_dlkm'):
       root=temp/part;root.mkdir()
       subprocess.run(['fsck.erofs','--extract='+str(root),str(release/(part+'.img'))],check=True,stdout=subprocess.DEVNULL)
       parts[part]=root
      sysroot=parts['system_dlkm']/'lib/modules'/kernel_release
      vroot=parts['vendor_dlkm']/'lib/modules'
      check(sysroot.is_dir() and vroot.is_dir(),'Native DLKM module roots missing')
      system={p.name:p for p in sysroot.rglob('*.ko')}
      vendor={p.name:p for p in vroot.glob('*.ko')}
      bootnames=set(boot['module_names'])
      check(set(system)==set(layout['system_dlkm']['modules']) and set(vendor)==set(layout['vendor_dlkm']['modules']),'Native DLKM partition inventory differs')
      check('moto_swap.ko' in vendor and 'zsmalloc.ko' in system and 'zsmalloc.ko' in bootnames,'Swap provider or allocator missing')
      check(not ({'zram.ko','watchdogtest.ko'} & (bootnames|system.keys()|vendor.keys())),'Excluded module staged')
      sm=(sysroot/'modules.load').read_text().splitlines();vm=(vroot/'modules.load').read_text().splitlines()
      check(sm==layout['system_dlkm']['load'] and vm==layout['vendor_dlkm']['load'],'DLKM load policy changed')
      check(any(x.endswith('/zsmalloc.ko') for x in sm) and 'moto_swap.ko' in vm,'Swap provider load order missing')
      check(boot['module_load'].index('gh_mem_notifier.ko')<boot['module_load'].index('mem_buf_dev.ko'),'First-stage mem_buf order')
      check(boot['module_load'].index('zsmalloc.ko')<boot['module_load'].index('mem_buf_dev.ko'),'First-stage zsmalloc order')
      sources={P(rel).name:out/rel for rel in prov['modules']}
      names=bootnames|system.keys()|vendor.keys()
      lookup={name.removesuffix('.ko').replace('-','_'):name for name in names}
      builtin={P(x).name.removesuffix('.ko').replace('-','_') for x in (out/'modules.builtin').read_text().splitlines()}
      cross=[]
      for name in names:
       check(name in sources,'Module absent from current build: '+name)
       check(output('modinfo','-F','vermagic',sources[name]).startswith(kernel_release+' '),'Module vermagic mismatch: '+name)
       for dep in filter(None,output('modinfo','-F','depends',sources[name]).strip().split(',')):
        key=dep.replace('-','_')
        if key in builtin:continue
        check(key in lookup,'Missing module dependency: '+name+' -> '+dep)
        provider=lookup[key]
        if name in vendor and provider in system:cross.append([name,provider])
      for part,root,modules in [('system_dlkm',sysroot,system),('vendor_dlkm',vroot,vendor)]:
       for meta in ('modules.dep','modules.alias','modules.softdep','modules.load'):
        check((root/meta).is_file(),'Missing native metadata: '+str(root/meta))
       entries={}
       for line in (root/'modules.dep').read_text().splitlines():
        left,sep,right=line.partition(':');check(bool(sep),'Malformed modules.dep: '+part)
        entries[P(left).name]={P(value).name for value in right.split()}
       check(set(entries)==set(modules),'modules.dep inventory mismatch: '+part)
       for name,deps in entries.items():check(deps.issubset(modules.keys()),'modules.dep crosses partition: '+part+' '+name)
       for name,path in modules.items():
        record=dlkm['native_modules'].get(name)
        check(bool(record) and sha(path)==record['sha256'],'Packaged module differs from current signed copy: '+name)
      bootcheck=temp/'boot';vendorcheck=temp/'vendor_boot';bootcheck.mkdir();vendorcheck.mkdir()
      check('boot image header version: 4' in output('unpack_bootimg','--boot_img',release/'boot.img','--out',bootcheck),'Boot header version')
      check('vendor boot image header version: 4' in output('unpack_bootimg','--boot_img',release/'vendor_boot.img','--out',vendorcheck),'Vendor boot header version')
      check(sha(bootcheck/'kernel')==prov['files']['arch/arm64/boot/Image'],'Boot Image differs from current build')
      tree=boot['device_trees'];built_tree=release/tree['base_dtb']['path']
      check(sha(vendorcheck/'dtb')==sha(built_tree)==tree['base_dtb']['sha256'],'Packaged merged DTB differs from source-built tree')
      check(sha(P(__file__).with_name('package.py'))==tree['merger_sha256'],'Qualcomm DT merger changed')
      for rel,digest in tree['compiled_overlay_hashes'].items():check(sha(out/rel)==digest,'Compiled DTBO source changed: '+rel)
      check(len(tree['dtbo_entries'])==7 and tree['selected_index']==3,'CTWO DTBO selection metadata changed')
      dtbo=(release/'dtbo.img').read_bytes()
      magic,total,header,entry_size,count,offset,page,version=struct.unpack_from('>8I',dtbo)
      check((magic,header,entry_size,count,offset,page,version)==(0xd7b7ab1e,32,32,7,32,4096,0),'Native DTBO table invalid')
      for row in tree['dtbo_entries']:
       i=row['index'];size,pos,ident,rev,c0,c1,c2,c3=struct.unpack_from('>8I',dtbo,offset+i*entry_size)
       check(size==row['size'] and sha_bytes(dtbo[pos:pos+size])==row['sha256'] and not any((ident,rev,c0,c1,c2,c3)),'Native DTBO entry changed: '+str(i))
      fwcheck=temp/'firmware_vendor';fwcheck.mkdir()
      output('unpack_bootimg','--boot_img',firmware/'vendor_boot.img','--out',fwcheck)
      check(sha(vendorcheck/'bootconfig')==sha(fwcheck/'bootconfig')==boot['bootconfig_sha256'],'Selected firmware bootconfig changed')
     root=descriptors(a.vbmeta_stock)
     comparison={part:{'root':root.get(part),'new':descriptors(release/(part+'.img')).get(part)}
                 for part in ('boot','vendor_boot','dtbo','system_dlkm','vendor_dlkm')}
     for row in comparison.values():row['matches']=row['root']==row['new']
     report={'status':'STRUCTURAL_VALIDATION_PASS; DEVELOPMENT_AVB_ONLY; RUNTIME_UNVERIFIED',
             'kernel_release':kernel_release,'source_head':prov['source_head'],'source_dirty':prov['source_dirty'],
             'source_sha256':prov['source_sha256'],'firmware':{'android_version':a.android_version,
             'directory':str(firmware),'images':selected['images']},
             'vbmeta':{'source':str(a.vbmeta_stock),'source_sha256':sha(a.vbmeta_stock),'algorithm':'NONE','flags':1},
             'images':{name:{'sha256':sha(release/name),'size':(release/name).stat().st_size}
                       for name in ('boot.img','vendor_boot.img','dtbo.img','system_dlkm.img','vendor_dlkm.img','vbmeta.img')},
             'module_counts':{'vendor_boot':len(bootnames),'system_dlkm':len(system),
                              'vendor_dlkm':len(vendor),'unique':len(names)},
             'device_trees':tree,'cross_partition_dependencies':cross,
             'root_vbmeta_descriptors':comparison,
             'runtime_uncertainty':'Unlocked development vbmeta does not authenticate changed images; hardware boot unverified'}
     (release/'release-validation.json').write_text(json.dumps(report,indent=2)+'\n')
     print(json.dumps({'module_counts':report['module_counts'],
                       'root_descriptor_matches':{part:row['matches'] for part,row in comparison.items()},
                       'status':report['status']},indent=2))
    return locals()


def gate_main():
    _gate_namespace()['main']()


def main():
    commands = {'provenance': provenance_main, 'gate': gate_main}
    if len(sys.argv) < 2 or sys.argv[1] not in commands:
        raise SystemExit('Usage: validate.py {provenance,gate} [original arguments]')
    command = sys.argv[1]
    sys.argv = [f'validate.py {command}', *sys.argv[2:]]
    commands[command]()


if __name__ == '__main__':
    main()
