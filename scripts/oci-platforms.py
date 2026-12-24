#!/usr/bin/env python3
"""Splits the multi-platform OCI image layout of the release build into one layout per platform (T26). Standard
library only.

    python3 -I scripts/oci-platforms.py --digest <sha256:...> --platform <os/arch> [--platform ...]
        [--label <key>=<value> ...] <layout> <out>

<layout> is an OCI image layout directory, as BuildKit's oci exporter writes it (unpacked from its tar): index.json
holds one descriptor, that of the image index, whose digest must be --digest, and the image index lists exactly the
given platforms, once each. Every blob they use must be present with the digest it is named by, and each platform's
image configuration must hold every --label with that value. For each platform,
<out>/<os>-<arch> becomes a layout of that platform's image alone, its blobs hard links to those of <layout> (copies
where a link cannot be made), so that Trivy and Syft, which take the first image of a layout or the host's platform,
read exactly that platform's image.

Prints `index=<digest>` and one `<os>-<arch>=<digest>` line per platform, in the order given, for $GITHUB_OUTPUT;
exit 0 done, 1 the layout breaks these rules, 2 usage error or a file that cannot be read or written.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path

INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
DIGEST = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


class LayoutError(Exception):
    pass


def blob_path(layout, digest):
    if not isinstance(digest, str) or not DIGEST.match(digest):
        raise LayoutError(f"{digest!r} is not a sha256 digest")
    return layout / "blobs" / "sha256" / digest.split(":", 1)[1]


def read_blob(layout, digest):
    path = blob_path(layout, digest)
    try:
        data = path.read_bytes()
    except OSError as error:
        raise LayoutError(f"blob {digest} cannot be read: {error}") from None
    if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
        raise LayoutError(f"blob {digest} does not have that digest")
    return data


def check_blob(layout, digest):
    path = blob_path(layout, digest)
    sha = hashlib.sha256()
    try:
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                sha.update(chunk)
    except OSError as error:
        raise LayoutError(f"blob {digest} cannot be read: {error}") from None
    if "sha256:" + sha.hexdigest() != digest:
        raise LayoutError(f"blob {digest} does not have that digest")


def json_object(data, what):
    try:
        value = json.loads(data)
    except ValueError as error:
        raise LayoutError(f"{what} is not JSON: {error}") from None
    if not isinstance(value, dict):
        raise LayoutError(f"{what} is not a JSON object")
    return value


def descriptors_of(document, what):
    descriptors = document.get("manifests") or []
    if not isinstance(descriptors, list) or not all(isinstance(d, dict) for d in descriptors):
        raise LayoutError(f"the manifests of {what} are not a list of JSON objects")
    return descriptors


def platform_name(descriptor):
    platform = descriptor.get("platform") or {}
    name = f"{platform.get('os', 'unknown')}/{platform.get('architecture', 'unknown')}"
    return name + (f"/{platform['variant']}" if platform.get("variant") else "")


def split(layout, out, digest, platforms, labels):
    try:
        top = (layout / "index.json").read_text(encoding="utf-8")
    except (OSError, ValueError) as error:
        raise LayoutError(f"index.json cannot be read: {error}") from None
    descriptors = descriptors_of(json_object(top, "index.json"), "index.json")
    if len(descriptors) != 1 or descriptors[0].get("mediaType") not in INDEX_TYPES:
        raise LayoutError("index.json does not hold exactly one descriptor, that of an image index")
    if descriptors[0].get("digest") != digest:
        raise LayoutError(f"the image index is {descriptors[0].get('digest')}, not {digest}")
    index = json_object(read_blob(layout, digest), f"the image index {digest}")

    manifests = {}
    for descriptor in descriptors_of(index, "the image index"):
        name = platform_name(descriptor)
        if name == "unknown/unknown":
            raise LayoutError(f"the image index lists {descriptor.get('digest')} with no platform (an attestation?)")
        if name in manifests:
            raise LayoutError(f"the image index lists {name} twice")
        manifests[name] = descriptor
    if sorted(manifests) != sorted(platforms):
        raise LayoutError(f"the image index lists {', '.join(sorted(manifests)) or 'nothing'}, "
                          f"not {', '.join(sorted(platforms))}")

    results = [("index", digest)]
    for name in platforms:
        descriptor = manifests[name]
        manifest = json_object(read_blob(layout, descriptor["digest"]), f"{name}'s manifest")
        config = json_object(read_blob(layout, manifest["config"]["digest"]), f"{name}'s configuration")
        found = (config.get("config") or {}).get("Labels") or {}
        for key, value in labels:
            if found.get(key) != value:
                raise LayoutError(f"{name}: label {key} is {found.get(key)!r}, not {value!r}")
        blobs = [descriptor["digest"], manifest["config"]["digest"]] + [layer["digest"] for layer in manifest["layers"]]
        target = out / name.replace("/", "-")
        (target / "blobs" / "sha256").mkdir(parents=True, exist_ok=False)
        for blob in blobs:
            check_blob(layout, blob)
            source, dest = blob_path(layout, blob), blob_path(target, blob)
            if not dest.exists():
                try:
                    os.link(source, dest)
                except OSError:
                    shutil.copyfile(source, dest)
        (target / "oci-layout").write_text(json.dumps({"imageLayoutVersion": "1.0.0"}) + "\n", encoding="utf-8")
        single = {"schemaVersion": 2, "mediaType": INDEX_TYPES[0], "manifests": [descriptor]}
        (target / "index.json").write_text(json.dumps(single) + "\n", encoding="utf-8")
        results.append((name.replace("/", "-"), descriptor["digest"]))
    return results


def main(argv):
    parser = argparse.ArgumentParser(description="Splits a multi-platform OCI image layout into one per platform.")
    parser.add_argument("--digest", required=True, help="the image index's digest, as the build reported it")
    parser.add_argument("--platform", action="append", required=True, help="os/arch, once per platform")
    parser.add_argument("--label", action="append", default=[], help="key=value, a label each image must have")
    parser.add_argument("layout", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args(argv)
    if not DIGEST.match(args.digest):
        parser.error(f"--digest {args.digest!r} is not a sha256 digest")
    labels = [label.split("=", 1) for label in args.label]
    if any(len(label) != 2 or not label[0] for label in labels):
        parser.error("--label takes key=value")
    try:
        results = split(args.layout, args.out, args.digest, args.platform, labels)
    except LayoutError as error:
        print(f"{args.layout}: {error}", file=sys.stderr)
        return 1
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        print(f"{args.layout}: a manifest is not valid: {error!r}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"{args.out}: cannot be written: {error}", file=sys.stderr)
        return 2
    for name, digest in results:
        print(f"{name}={digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
