#!/usr/bin/env python3
# Copyright 2026 The AvaloniaUI Project. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Generates THIRD_PARTY_NOTICES.txt and an SPDX SBOM for av_libGLESv2.dll.

The component list is derived from the build itself, not maintained by hand:

  1. The objects the linker kept in the DLL are read from its linker map
     (written when LINK=/MAP is set during the build): objects in static
     libraries that nothing references are not linked at all. The source file
     of each kept object comes from its compile command (`ninja -t compdb`),
     and every header it included from the compiler-reported dependencies
     (`ninja -t deps`, recorded from /showIncludes during the build).
     Libraries from outside the build (the Microsoft C/C++ runtime and Windows
     import libraries) are resolved on the link's search path and listed.
  2. Each file is attributed to a component: an entry in overrides.json if one
     matches, otherwise the nearest enclosing directory with a README.chromium
     (Chromium's third-party metadata convention), otherwise ANGLE itself.
  3. Completeness check: the copyright header of every attributed file is
     scanned. A file that carries a copyright holder not expected for its
     component, or a file outside the checkout that is not a known SDK
     location, fails the run. New third-party code therefore cannot slip in
     without being attributed.

Run after building libGLESv2.dll with ninja (use_siso=false, so that header
dependencies are recorded in .ninja_deps) and LINK=/MAP in the environment,
passing every output directory:

  python nuget/notices/generate_notices.py --out-dir out/x64 --out-dir out/x86 \
      --out-dir out/arm64 --notices out/notices/THIRD_PARTY_NOTICES.txt \
      --sbom out/notices/sbom.spdx.json
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import uuid

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, '..', '..'))

CSPROJ = os.path.join(ROOT, 'nuget', 'Avalonia.Angle.Windows.Natives.csproj')

# Copyright and license headers are only looked for at the top of a file.
HEADER_SCAN_LINES = 60
COPYRIGHT_RE = re.compile(r'Copyright\s*(?:\(c\)|©)?\s*(.*)', re.IGNORECASE)
# Text that indicates a license other than ANGLE's own one-line BSD reference.
FOREIGN_LICENSE_MARKERS = [
    'SPDX-License-Identifier',
    'Permission is hereby granted',
    'Apache License',
    'GNU General Public License',
    'GNU Lesser General Public License',
    'Mozilla Public License',
    'LLVM Exceptions',
    'Part of the LLVM Project',
    'Redistribution and use in source and binary forms',
    'public domain',
]
C_SOURCE_EXTENSIONS = ('.c', '.cc', '.cpp', '.cxx')
# Build tooling that can appear in recorded dependencies but is not part of the binary.
BUILD_TOOL_EXTENSIONS = ('.py', '.pyc', '.exe', '.bat', '.cmd', '.gn', '.gni', '.json')

# Build inputs that end up in the binary. Extensionless headers (such as libc++'s <vector>) are
# picked up from the compiler-reported dependencies instead.
SOURCE_EXTENSIONS = ('.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx', '.inc', '.inl',
                     '.ipp', '.def', '.asm', '.s', '.hlsl', '.rc')


def log(msg):
    print(msg, file=sys.stderr)


def norm(path):
    return os.path.normcase(os.path.normpath(path))


def rel_to_root(path):
    return os.path.relpath(path, ROOT).replace('\\', '/')


def find_ninja():
    for candidate in (os.path.join(ROOT, 'third_party', 'ninja', 'ninja.exe'),
                      os.path.join(ROOT, 'third_party', 'ninja', 'ninja')):
        if os.path.isfile(candidate):
            return candidate
    found = shutil.which('ninja')
    if not found:
        sys.exit('ninja not found (expected third_party/ninja or on PATH)')
    return found


def ninja(out_dir, *args):
    result = subprocess.run([find_ninja(), '-C', out_dir] + list(args),
                            check=True,
                            capture_output=True,
                            text=True,
                            encoding='utf-8',
                            errors='replace')
    return result.stdout


def resolve(out_dir, path):
    path = path.strip()
    if not path:
        return None
    if not os.path.isabs(path):
        path = os.path.join(out_dir, path)
    return os.path.normpath(path)


# " 0001:00000010  ?symbol@@  0000000180001010 f i  Lib:Object" (f and i flags are optional).
MAP_SYMBOL_RE = re.compile(r'^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]+\s+(\S+)\s+[0-9a-fA-F]{8,16}\s+'
                           r'(?:[fi]\s+)*(.+?)\s*$')
MAP_RESOURCES = 'internal .obj file created from .res files'
# Constants and string literals are merged by content across objects and credited to an
# arbitrary one of them, so they do not show that an object's own code was linked.
MERGED_CONSTANT_PREFIXES = ('__real@', '__xmm@', '__ymm@', '__zmm@', '??_C@')


def read_link_map(out_dir, target, objects, built_libs):
    """Returns (kept object names, external library names) from the linker map of `target`.

    Objects in static libraries are only linked when something references them, and
    /OPT:REF drops unreferenced code, so the map is the record of what the binary contains.
    """
    map_path = os.path.join(out_dir, os.path.splitext(target)[0] + '.map')
    if not os.path.isfile(map_path):
        sys.exit('%s not found: link %s with LINK=/MAP in the environment so that the linker '
                 'reports which objects the binary contains' % (map_path, target))
    target_path = os.path.join(out_dir, target)
    if os.path.isfile(target_path) and os.path.getmtime(map_path) + 1 < os.path.getmtime(target_path):
        sys.exit('%s is older than %s: relink with LINK=/MAP' % (map_path, target_path))

    kept = set()
    external_libs = set()
    in_symbols = False
    with open(map_path, encoding='utf-8', errors='replace') as f:
        for line in f:
            if 'Publics by Value' in line or line.strip() == 'Static symbols':
                in_symbols = True
                continue
            m = MAP_SYMBOL_RE.match(line) if in_symbols else None
            if not m:
                continue
            symbol, contributor = m.group(1), m.group(2)
            if contributor.startswith('<') or contributor == MAP_RESOURCES:
                continue  # <absolute>, <linker-defined>; resources are handled separately.
            if symbol.startswith(MERGED_CONSTANT_PREFIXES):
                continue
            lib, sep, member = contributor.rpartition(':')
            if not sep:
                kept.add(contributor.lower())  # Object file or member of a thin archive.
            elif lib.lower() in built_libs:
                kept.add(member.lower())
            else:
                external_libs.add(lib)

    object_names = set(os.path.basename(o).lower() for o in objects)
    unknown = sorted(kept - object_names)
    if unknown:
        sys.exit('%s lists objects that are not part of the build of %s: %s' %
                 (map_path, target, ', '.join(unknown[:10])))
    return kept, external_libs


def find_libraries(out_dir, target, names):
    """Resolves library names from the linker map to files, using the link's search path."""
    command = ninja(out_dir, '-t', 'commands', '-s', target).strip().splitlines()[-1]
    search = [a or b for a, b in re.findall(r'"[-/]libpath:([^"]+)"|[-/]libpath:(\S+)', command,
                                            re.IGNORECASE)]
    search += [p for p in os.environ.get('LIB', '').split(os.pathsep) if p]
    found = {}
    for name in names:
        found[name] = None
        for directory in search:
            candidate = os.path.join(resolve(out_dir, directory), name + '.lib')
            if os.path.isfile(candidate):
                found[name] = os.path.normpath(candidate)
                break
    return found


def collect_build_files(out_dir, target):
    """Returns (files, objects, libraries) for everything linked into `target`."""
    out_dir = os.path.abspath(out_dir)
    if not os.path.isfile(os.path.join(out_dir, '.ninja_deps')):
        sys.exit('%s has no .ninja_deps: build %s with ninja first so header dependencies '
                 'are recorded' % (out_dir, target))

    inputs = [resolve(out_dir, line) for line in ninja(out_dir, '-t', 'inputs', target).splitlines()]
    inputs = [p for p in inputs if p]
    all_objects = [p for p in inputs if p.lower().endswith(('.obj', '.o', '.res'))]
    built_libs = set(
        os.path.splitext(os.path.basename(p))[0].lower() for p in inputs if p.lower().endswith('.lib'))
    kept, external_libs = read_link_map(out_dir, target, all_objects, built_libs)
    # Resources carry no symbols but are always linked.
    objects = [
        o for o in all_objects
        if os.path.basename(o).lower() in kept or o.lower().endswith('.res')
    ]
    log('%s: linker kept %d of %d objects' % (out_dir, len(objects), len(all_objects)))
    libraries = find_libraries(out_dir, target, external_libs)

    # The source of each object, from its compile command. `-t inputs` alone would also return
    # files that are only inputs of code generation actions (for example hashed source lists).
    object_set = set(norm(o) for o in objects)
    files = set()
    compiled = set()
    for entry in json.loads(ninja(out_dir, '-t', 'compdb')):
        output = entry.get('output')
        if not output or norm(resolve(out_dir, output)) not in object_set:
            continue
        source = resolve(entry.get('directory', out_dir), entry['file'])
        compiled.add(norm(resolve(out_dir, output)))
        if os.path.isfile(source):
            files.add(source)
    uncompiled = object_set - compiled
    if uncompiled:
        sys.exit('No compile command found for %d objects in %s, e.g.:\n  %s' %
                 (len(uncompiled), out_dir, '\n  '.join(sorted(uncompiled)[:10])))

    # Header dependencies, as reported by the compiler during the build.
    missing = []
    for chunk_start in range(0, len(objects), 200):
        chunk = [os.path.relpath(o, out_dir) for o in objects[chunk_start:chunk_start + 200]]
        for line in ninja(out_dir, '-t', 'deps', *chunk).splitlines():
            if not line.strip():
                continue
            if not line.startswith(' '):
                if 'deps not found' in line or 'STALE' in line:
                    missing.append(line.split(':')[0].strip())
                continue
            dep = resolve(out_dir, line)
            # The resource compiler wrapper records its own scripts as dependencies.
            if dep and os.path.isfile(dep) and not dep.lower().endswith(BUILD_TOOL_EXTENSIONS):
                files.add(dep)

    # Objects without recorded deps would make the scan incomplete, unless they were not
    # compiled from C/C++ (resources, assembly), which have no header dependencies.
    unrecorded = []
    for obj in missing:
        query = ninja(out_dir, '-t', 'query', obj)
        sources = re.findall(r'^\s{4}(\S.*)$', query.split('outputs:')[0], re.MULTILINE)
        if any(s.strip().lower().endswith(C_SOURCE_EXTENSIONS) for s in sources):
            unrecorded.append(obj)
        else:
            log('note: no header deps for %s (not compiled from C/C++)' % obj)
    if unrecorded:
        sys.exit('Missing or stale header deps for %d objects in %s, e.g.:\n  %s\n'
                 'Build with ninja (use_siso=false) before generating notices.' %
                 (len(unrecorded), out_dir, '\n  '.join(unrecorded[:10])))
    return files, objects, libraries


def parse_readme_chromium(path):
    fields = {}
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            m = re.match(r'^([A-Za-z][A-Za-z ]*):\s*(.*)$', line)
            if not m:
                if line.strip() == '' and fields:
                    # Metadata block ends at the first blank line after fields.
                    if 'Description' in fields:
                        break
                continue
            key, value = m.group(1).strip(), m.group(2).strip()
            fields.setdefault(key, value)
    return fields


def git_revision(directory):
    try:
        out = subprocess.run(['git', '-C', directory, 'rev-parse', 'HEAD'],
                             check=True,
                             capture_output=True,
                             text=True).stdout.strip()
        top = subprocess.run(['git', '-C', directory, 'rev-parse', '--show-toplevel'],
                             check=True,
                             capture_output=True,
                             text=True).stdout.strip()
        return out, os.path.normpath(top)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None, None


class Component:

    def __init__(self, key, name, root, license_files, spdx, url=None, version=None,
                 copyright_patterns=None, note=None):
        self.key = key
        self.name = name
        self.root = root
        self.license_files = license_files
        self.spdx = spdx or 'NOASSERTION'
        self.url = url
        self.version = version
        self.revision = None
        self.copyright_patterns = [re.compile(p, re.IGNORECASE) for p in (copyright_patterns or [])]
        self.note = note
        self.revision_from = None
        # License the code is distributed under within the package, when a license exception
        # lets it differ from the component's own license (for example Bison's).
        self.package_spdx = None
        self.readme_revision = None
        self.files = set()
        self.copyrights = set()


class Attributor:

    def __init__(self, overrides_path):
        with open(overrides_path, encoding='utf-8') as f:
            config = json.load(f)
        self.config = config
        self.components = {}
        self.overrides = []
        self.readme_cache = {}

        angle = config['angle']
        self.angle = self._make(
            'angle',
            Component('angle', angle['name'], ROOT,
                      [os.path.join(ROOT, p) for p in angle['license_files']], angle['spdx'],
                      angle.get('url'), copyright_patterns=angle['copyright_patterns']))
        self.angle_license_markers = angle.get('allowed_license_markers', [])

        for entry in config['overrides']:
            comp = Component(entry['key'], entry['name'], None,
                             [os.path.join(ROOT, p) for p in entry['license_files']],
                             entry.get('spdx'), entry.get('url'), entry.get('version'),
                             entry.get('copyright_patterns'), entry.get('note'))
            if entry.get('revision_from'):
                comp.revision_from = os.path.join(ROOT, entry['revision_from'])
            comp.package_spdx = entry.get('package_spdx')
            comp = self._make(entry['key'], comp)
            for prefix in entry['paths']:
                self.overrides.append((norm(os.path.join(ROOT, prefix)), comp))
        # Longest prefix wins.
        self.overrides.sort(key=lambda x: -len(x[0]))

        self.readme_overrides = config.get('readme_chromium_overrides', {})
        self.ignored = [norm(os.path.join(ROOT, p)) for p in config.get('ignored_paths', [])]
        self.system_markers = [norm(m).lower() for m in config.get('system_path_markers', [])]

    def _make(self, key, comp):
        self.components[key] = comp
        return comp

    def _from_readme(self, directory):
        if directory in self.readme_cache:
            return self.readme_cache[directory]
        readme = os.path.join(directory, 'README.chromium')
        fields = parse_readme_chromium(readme)
        rel = rel_to_root(directory)
        extra = self.readme_overrides.get(rel, {})
        if 'license_files' in extra:
            # Overrides are relative to the repository root.
            license_files = [os.path.join(ROOT, f) for f in extra['license_files']]
        else:
            license_files = [
                os.path.join(directory, f.strip())
                for f in fields.get('License File', '').split(',')
                if f.strip()
            ]
        name = extra.get('name') or fields.get('Name') or rel
        comp = Component(rel, name, directory, license_files,
                         extra.get('spdx') or fields.get('License'),
                         extra.get('url') or fields.get('URL'),
                         extra.get('version') or fields.get('Version'),
                         extra.get('copyright_patterns'), extra.get('note'))
        if comp.version and comp.version.upper() in ('N/A', 'NONE', 'DEPS', 'UNKNOWN'):
            comp.version = None
        # Used only when the component is not its own git checkout.
        readme_revision = fields.get('Revision', '')
        if re.match(r'^[0-9a-f]{7,40}$', readme_revision):
            comp.readme_revision = readme_revision
        comp = self._make(rel, comp)
        self.readme_cache[directory] = comp
        return comp

    def is_system(self, path):
        p = norm(path).lower()
        return any(marker in p for marker in self.system_markers)

    def attribute(self, path):
        p = norm(path)
        if any(p.startswith(i) for i in self.ignored):
            return None
        for prefix, comp in self.overrides:
            if p == prefix or p.startswith(prefix + os.sep):
                return comp
        directory = os.path.dirname(path)
        root = norm(ROOT)
        while norm(directory).startswith(root) and norm(directory) != root:
            if os.path.isfile(os.path.join(directory, 'README.chromium')):
                return self._from_readme(directory)
            directory = os.path.dirname(directory)
        return self.angle


def source_path_for(path, out_dirs):
    """Maps a generated file to the source directory it was generated for."""
    p = norm(path)
    for out_dir in out_dirs:
        gen = norm(os.path.join(out_dir, 'gen'))
        if p.startswith(gen + os.sep):
            return os.path.join(ROOT, os.path.relpath(path, os.path.join(out_dir, 'gen')))
        if p.startswith(norm(out_dir) + os.sep):
            return None
    return path


def scan_copyright_lines(lines):
    holders = []
    for line in lines:
        m = COPYRIGHT_RE.search(line)
        if not m:
            continue
        text = m.group(1).strip(' */#;-')
        # Skip prose such as "copyright notice" or "COPYRIGHT HOLDERS".
        if not re.search(r'\d{4}|\bThe\b|Inc|Ltd|Corp|Authors|Contributors', text):
            continue
        holders.append(re.sub(r'\s+', ' ', text))
    return holders


def scan_header(path):
    """Returns (copyright holders, header text) from the top of a file."""
    lines = []
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            for i, line in enumerate(f):
                if i >= HEADER_SCAN_LINES:
                    break
                lines.append(line)
    except OSError:
        pass
    return scan_copyright_lines(lines), ''.join(lines)


def component_revision(comp):
    """The git revision of the checkout the component's sources come from, if it has one."""
    if comp.key == 'angle':
        return git_revision(ROOT)[0]
    candidates = []
    if comp.revision_from:
        candidates.append(comp.revision_from)
    if comp.root:
        # Dependencies are usually checked out into the directory or its src/ subdirectory.
        candidates += [comp.root, os.path.join(comp.root, 'src')]
    for candidate in candidates:
        if not os.path.isdir(candidate):
            continue
        revision, top = git_revision(candidate)
        if revision and norm(top) == norm(candidate):
            return revision
    return comp.readme_revision


def read_text(path):
    with open(path, encoding='utf-8', errors='replace') as f:
        return f.read().replace('\r\n', '\n').strip('\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--out-dir', action='append', required=True,
                        help='Build output directory (repeat for each architecture).')
    parser.add_argument('--target', default='libGLESv2.dll')
    parser.add_argument('--overrides', default=os.path.join(SCRIPT_DIR, 'overrides.json'))
    parser.add_argument('--package-version',
                        help='Defaults to PackageVersion from the nuget csproj.')
    parser.add_argument('--notices', required=True, help='THIRD_PARTY_NOTICES.txt to write.')
    parser.add_argument('--sbom', help='SPDX 2.3 JSON SBOM to write.')
    parser.add_argument('--package-license',
                        help='PACKAGE_LICENSE.txt to write: package_license_header.txt followed '
                        'by the ANGLE license.')
    parser.add_argument('--files-list', help='Optional: write the file-to-component mapping.')
    args = parser.parse_args()
    if not args.package_version:
        with open(CSPROJ, encoding='utf-8') as f:
            m = re.search(r'<PackageVersion>([^<]+)</PackageVersion>', f.read())
        if not m:
            sys.exit('--package-version not given and not found in %s' % CSPROJ)
        args.package_version = m.group(1).strip()

    attributor = Attributor(args.overrides)
    out_dirs = [os.path.abspath(d) for d in args.out_dir]

    # Build arguments, for the record.
    build_args = {}
    for out_dir in out_dirs:
        with open(os.path.join(out_dir, 'args.gn'), encoding='utf-8') as f:
            build_args[os.path.basename(out_dir)] = ' '.join(
                l.strip() for l in f if l.strip() and not l.strip().startswith('#'))

    errors = []
    outside = set()
    system_libs = set()
    mapping = {}
    for out_dir in out_dirs:
        files, objects, libraries = collect_build_files(out_dir, args.target)
        log('%s: %d objects, %d source/header files' % (out_dir, len(objects), len(files)))
        for name, path in sorted(libraries.items()):
            if path is None:
                errors.append('%s: library "%s" from the linker map was not found on the link '
                              'search path' % (out_dir, name))
            elif attributor.is_system(path):
                system_libs.add(name.lower())
            elif norm(path).startswith(norm(ROOT) + os.sep):
                comp = attributor.attribute(path)
                if comp is not None:
                    comp.files.add(rel_to_root(path))
                    mapping[rel_to_root(path)] = comp.key
            else:
                outside.add(path)
        for path in sorted(files):
            source = source_path_for(path, out_dirs)
            if source is None:
                continue  # Build bookkeeping inside the output dir.
            if not norm(path).startswith(norm(ROOT) + os.sep):
                if attributor.is_system(path):
                    continue
                outside.add(path)
                continue
            comp = attributor.attribute(source)
            if comp is None:
                continue
            rel = rel_to_root(path)
            if rel in mapping:
                continue
            comp.files.add(rel)
            mapping[rel] = comp.key
            holders, header = scan_header(path)
            for holder in holders:
                comp.copyrights.add(holder)
                if comp.copyright_patterns and not any(p.search(holder) for p in comp.copyright_patterns):
                    errors.append('%s: copyright "%s" is not expected for component "%s"; add an '
                                  'override to %s' % (rel, holder, comp.name,
                                                      os.path.basename(args.overrides)))
            if comp is attributor.angle:
                # A file that falls through to ANGLE must not carry another license.
                for marker in FOREIGN_LICENSE_MARKERS:
                    if marker.lower() in header.lower():
                        errors.append('%s: header mentions "%s" but the file is attributed to '
                                      'ANGLE; add an override to %s' %
                                      (rel, marker, os.path.basename(args.overrides)))
                        break

    for path in sorted(outside):
        errors.append('%s: linked from outside the checkout and not a known SDK path' % path)

    used = [c for c in attributor.components.values() if c.files]
    for comp in used:
        if not comp.license_files:
            errors.append('%s (%s): no license file' % (comp.name, comp.key))
        for lf in comp.license_files:
            if not os.path.isfile(lf):
                errors.append('%s (%s): license file %s does not exist' %
                              (comp.name, comp.key, rel_to_root(lf)))
        comp.revision = component_revision(comp)
        if not spdx_license(comp.spdx):
            errors.append('%s (%s): license "%s" is not a valid SPDX expression; set "spdx" in %s' %
                          (comp.name, comp.key, comp.spdx, os.path.basename(args.overrides)))
        if comp.package_spdx and not spdx_license(comp.package_spdx):
            errors.append('%s (%s): package_spdx "%s" is not a valid SPDX expression' %
                          (comp.name, comp.key, comp.package_spdx))
        if not comp.copyrights:
            # Some projects (such as LLVM) keep copyright statements only in their license file.
            for lf in comp.license_files:
                if os.path.isfile(lf):
                    comp.copyrights.update(scan_copyright_lines(read_text(lf).splitlines()))

    if errors:
        log('\n'.join(errors))
        sys.exit('%d attribution error(s)' % len(errors))

    angle = attributor.angle
    others = sorted((c for c in used if c is not angle), key=lambda c: c.name.lower())

    for output in (args.notices, args.sbom, args.files_list, args.package_license):
        if output and os.path.dirname(os.path.abspath(output)):
            os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)

    write_notices(args, angle, others, build_args, sorted(system_libs))
    if args.package_license:
        write_package_license(args.package_license, angle)
    if args.sbom:
        write_sbom(args, angle, others, build_args)
    if args.files_list:
        with open(args.files_list, 'w', encoding='utf-8', newline='\n') as f:
            for path in sorted(mapping):
                f.write('%s\t%s\n' % (mapping[path], path))
    log('Wrote notices for %d components' % (len(others) + 1))


def describe(comp):
    lines = [comp.name]
    if comp.version:
        lines.append('Version: %s' % comp.version)
    if comp.revision:
        lines.append('Revision: %s' % comp.revision)
    if comp.url:
        lines.append('URL: %s' % comp.url)
    lines.append('License: %s' % comp.spdx)
    if comp.note:
        lines.append(comp.note)
    return lines


def wrap(text, width=76):
    lines, line = [], ''
    for word in text.split():
        if line and len(line) + 1 + len(word) > width:
            lines.append(line)
            line = word
        else:
            line = (line + ' ' + word).strip()
    if line:
        lines.append(line)
    return lines


def write_notices(args, angle, others, build_args, system_libs):
    sep = '=' * 78
    out = []
    out.append('THIRD-PARTY SOFTWARE NOTICES AND INFORMATION')
    out.append('Avalonia.Angle.Windows.Natives %s (av_libGLESv2.dll)' % args.package_version)
    out.append('')
    out.extend(
        wrap('av_libGLESv2.dll is a build of ANGLE. The components below are linked into it. '
             'The list is generated from the linker map of the released binaries and the '
             'compiler-reported includes of the code the linker kept (nuget/notices in the '
             'source repository), so it covers what is in this package.'))
    out.append('')
    out.append('Source: https://github.com/AvaloniaUI/angle (ANGLE revision %s)' %
               (angle.revision or 'unknown'))
    for arch, a in sorted(build_args.items()):
        out.append('Build arguments (%s): %s' % (arch, a))
    out.append('')
    out.extend(
        wrap('The DLL also links these Microsoft C/C++ runtime and Windows SDK libraries, which '
             'are provided by Microsoft under the Visual Studio and Windows SDK license terms '
             'and are not listed below: %s.' % ', '.join(system_libs)))
    out.append('')
    out.append('Components:')
    out.append('  - %s' % angle.name)
    for comp in others:
        out.append('  - %s%s' % (comp.name, (' ' + comp.version) if comp.version else ''))
    for comp in [angle] + others:
        out.append('')
        out.append(sep)
        out.extend(describe(comp))
        out.append(sep)
        for lf in comp.license_files:
            out.append('')
            out.append(read_text(lf))
    out.append('')
    with open(args.notices, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(out))


def write_package_license(path, angle):
    """The license file NuGet shows for the package: a pointer to the notices, then ANGLE's
    license unmodified."""
    out = [read_text(os.path.join(SCRIPT_DIR, 'package_license_header.txt'))]
    out.append('')
    out.append('=' * 78)
    out.append('%s license (%s)' % (angle.name, angle.spdx))
    out.append('=' * 78)
    for lf in angle.license_files:
        out.append('')
        out.append(read_text(lf))
    out.append('')
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(out))


def spdx_id(comp):
    return 'SPDXRef-Package-' + re.sub(r'[^A-Za-z0-9.-]', '-', comp.key)


SPDX_ID = r'[A-Za-z0-9.+-]+'
# A license, optionally with an exception: "Apache-2.0 WITH LLVM-exception".
SPDX_TERM_RE = re.compile(r'^%s(?:\s+WITH\s+%s)?$' % (SPDX_ID, SPDX_ID))


def spdx_license(value):
    """Returns an SPDX license expression, or None if `value` cannot be expressed as one."""
    # README.chromium may list several licenses separated by commas; all of them apply.
    parts = [re.sub(r'\s+', ' ', p.strip()) for p in (value or '').split(',') if p.strip()]
    if not parts or not all(SPDX_TERM_RE.match(p) for p in parts):
        return None
    return ' AND '.join(parts)


def write_sbom(args, angle, others, build_args):
    with open(args.notices, 'rb') as f:
        notices_hash = hashlib.sha256(f.read()).hexdigest()
    created = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    root_id = 'SPDXRef-Package-Avalonia.Angle.Windows.Natives'
    terms = []
    for comp in [angle] + others:
        for term in spdx_license(comp.package_spdx or comp.spdx).split(' AND '):
            if term not in terms:
                terms.append(term)
    package_license = ' AND '.join(sorted(terms))
    exercised = ['%s is distributed under %s (%s)' % (c.name, c.package_spdx, c.spdx)
                 for c in [angle] + others if c.package_spdx]
    packages = [{
        'SPDXID': root_id,
        'name': 'Avalonia.Angle.Windows.Natives',
        'versionInfo': args.package_version,
        'downloadLocation': 'https://github.com/AvaloniaUI/angle',
        'filesAnalyzed': False,
        # The package is an aggregate: every component's license applies to its part.
        'licenseConcluded': package_license,
        'licenseDeclared': package_license,
        # Copyright is held by the component authors, listed on each component.
        'copyrightText': 'NOASSERTION',
        'comment': ' '.join([
            'Components are those the linker kept in av_libGLESv2.dll according to its linker '
            'map, attributed through their compiled sources and compiler-reported includes.',
            'License exceptions exercised: %s.' % '; '.join(exercised) if exercised else '',
            'Build arguments: ' + '; '.join('%s: %s' % kv for kv in sorted(build_args.items())),
        ]).replace('  ', ' '),
    }]
    relationships = [{
        'spdxElementId': 'SPDXRef-DOCUMENT',
        'relationshipType': 'DESCRIBES',
        'relatedSpdxElement': root_id,
    }]
    for comp in [angle] + others:
        pkg = {
            'SPDXID': spdx_id(comp),
            'name': comp.name,
            'downloadLocation': comp.url or 'NOASSERTION',
            'filesAnalyzed': False,
            'licenseConcluded': spdx_license(comp.spdx),
            'licenseDeclared': spdx_license(comp.spdx),
            'copyrightText': '\n'.join(sorted(comp.copyrights)) or 'NOASSERTION',
        }
        if comp.version:
            pkg['versionInfo'] = comp.version
        if comp.revision:
            pkg['sourceInfo'] = 'git revision %s' % comp.revision
        if comp.note:
            pkg['comment'] = comp.note
        packages.append(pkg)
        relationships.append({
            'spdxElementId': root_id,
            'relationshipType': 'CONTAINS',
            'relatedSpdxElement': spdx_id(comp),
        })
    doc = {
        'spdxVersion': 'SPDX-2.3',
        'dataLicense': 'CC0-1.0',
        'SPDXID': 'SPDXRef-DOCUMENT',
        'name': 'Avalonia.Angle.Windows.Natives-%s' % args.package_version,
        'documentNamespace': 'https://github.com/AvaloniaUI/angle/spdx/%s-%s' %
                             (args.package_version, uuid.uuid4()),
        'creationInfo': {
            'created': created,
            'creators': ['Organization: AvaloniaUI', 'Tool: nuget/notices/generate_notices.py'],
            'comment': 'THIRD_PARTY_NOTICES.txt sha256: %s' % notices_hash,
        },
        'packages': packages,
        'relationships': relationships,
    }
    with open(args.sbom, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(doc, f, indent=2)
        f.write('\n')


if __name__ == '__main__':
    main()
