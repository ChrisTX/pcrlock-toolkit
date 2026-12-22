"""The variant budget (pcrlock check, refusal to update an oversized policy)
and the --location= check."""

import json

import efi
import pytest


def variants(sb, component, *digest_sets, pcr=4):
    """A <component>.pcrlock.d with one variant per digest set."""
    d = sb.pcrlock_d / f"{component}.pcrlock.d"
    d.mkdir(parents=True, exist_ok=True)
    for i, digests in enumerate(digest_sets):
        recs = [{"pcr": pcr, "digests": [{"hashAlg": "sha256", "digest": x}]} for x in digests]
        (d / f"v{i}.pcrlock").write_text(json.dumps({"records": recs}))


def check_table(stdout):
    rows = [ln.split(None, 2) for ln in stdout.splitlines()[1:] if ln.strip()]
    return {int(r[0]): (int(r[1]), r[2]) for r in rows}


def test_product_before_window(sb):
    variants(sb, "625-shim", ["a"], ["b"])
    variants(sb, "630-systemd-boot", ["c"], ["d"])
    variants(sb, "650-uki", ["e"], ["f"])
    r = sb.ok("check")
    assert r.stdout.splitlines()[0].split() == ["PCR", "VALUES", "STATE"]
    assert check_table(r.stdout) == {4: (8, "at the limit, no room for another variant")}


def test_over_the_limit(sb):
    variants(sb, "625-shim", ["a"], ["b"])
    variants(sb, "630-systemd-boot", ["c"], ["d"])
    variants(sb, "650-uki", ["e"], ["f"], ["g"])
    r = sb.run("check")
    assert r.returncode == 1
    assert check_table(r.stdout) == {4: (12, "over the limit (max 8)")}


def test_identical_variants_count_once(sb):
    variants(sb, "625-shim", ["a"], ["a"])
    assert check_table(sb.ok("check").stdout) == {4: (1, "ok")}


def test_window_stop_points(sb):
    # PCR 15 with --location=791:940-: 785 and 790 before the window are
    # mandatory, then the boot may stop after each window component that
    # touches the PCR: 1 + 2 + 2 + 4 = 9. 950 is after the window end.
    variants(sb, "785-mor-lock", ["m"], pcr=15)
    variants(sb, "790-platsec", ["p"], pcr=15)
    variants(sb, "795-cryptsetup-root", ["r1"], ["r2"], pcr=15)
    variants(sb, "799-initrd-seal", ["s"], pcr=15)
    variants(sb, "841-cryptsetup-secondary", ["x1"], ["x2"], pcr=15)
    variants(sb, "950-shutdown", ["z1"], ["z2"], ["z3"], pcr=15)
    r = sb.run("check")
    assert check_table(r.stdout) == {15: (9, "over the limit (max 8)")}


def test_components_not_touching_pcr_add_no_stop(sb):
    variants(sb, "795-cryptsetup-root", ["r1"], ["r2"], pcr=15)
    variants(sb, "800-other", ["o1"], ["o2"], ["o3"], pcr=11)
    assert check_table(sb.ok("check").stdout)[15] == (3, "ok")


def test_pcr_mask_from_execstart(sb):
    sb.execstart("/usr/lib/systemd/systemd-pcrlock make-policy --location=791:940- --pcr=4")
    variants(sb, "625-shim", ["a"], ["b"])
    variants(sb, "795-x", ["c"], pcr=15)
    assert set(check_table(sb.ok("check").stdout)) == {4}


def record(digest, pcr=4):
    return json.dumps({"records": [{"pcr": pcr, "digests": [{"hashAlg": "sha256", "digest": digest}]}]})


def test_varlib_components_are_counted(sb):
    variants(sb, "625-shim", ["a"], ["b"])
    sb.varlib.mkdir(parents=True)
    (sb.varlib / "626-other.pcrlock").write_text(record("q"))
    assert check_table(sb.ok("check").stdout) == {4: (2, "ok")}


def test_variants_are_overridden_one_by_one(sb):
    # Like /usr/lib's 500-separator with the error variant replaced from
    # /etc: a same-named variant file in a higher-priority directory
    # replaces only that variant; the others still count.
    variants(sb, "500-separator", ["ok"])  # /etc: v0.pcrlock
    lower = sb.varlib / "500-separator.pcrlock.d"
    lower.mkdir(parents=True)
    (lower / "v0.pcrlock").write_text(record("error"))  # overridden by /etc's v0
    (lower / "v1.pcrlock").write_text(record("other"))  # still a variant
    assert check_table(sb.ok("check").stdout) == {4: (2, "ok")}


def test_dev_null_masks_a_variant(sb):
    variants(sb, "500-separator", ["ok"], ["error"])
    v1 = sb.pcrlock_d / "500-separator.pcrlock.d/v1.pcrlock"
    v1.unlink()
    v1.symlink_to("/dev/null")
    assert check_table(sb.ok("check").stdout) == {4: (1, "ok")}


def test_real_list_components_format():
    # The stub's output shape must match the real tool's (no root needed).
    import shutil
    import subprocess

    import pytest
    tool = "/usr/lib/systemd/systemd-pcrlock"
    if not shutil.which(tool):
        pytest.skip("no systemd-pcrlock")
    r = subprocess.run([tool, "list-components", "--json=short"], capture_output=True,
                       text=True, check=False)
    if r.returncode != 0:
        pytest.skip(f"list-components failed: {r.stderr.strip()}")
    doc = json.loads(r.stdout)
    assert isinstance(doc, list)
    for entry in doc:
        assert set(entry) == {"id", "variants"}
        assert isinstance(entry["id"], str) and isinstance(entry["variants"], str)
    ids = [e["id"] for e in doc]
    assert ids == sorted(ids)


# --- location ---------------------------------------------------------------------

def test_location_mismatch(sb):
    sb.execstart("/usr/lib/systemd/systemd-pcrlock make-policy --strict=yes")
    r = sb.run("check")
    assert r.returncode == 1
    assert ("systemd-pcrlock-make-policy.service uses --location=760-:940-, "
            "but Location= is 791:940-") in r.stderr
    assert ("ExecStart=/usr/lib/systemd/systemd-pcrlock make-policy --location=791:940- --strict=yes"
            in r.stderr)


def test_location_from_config(sb):
    sb.conf("Location=760-:940-\n")
    sb.execstart("/usr/lib/systemd/systemd-pcrlock make-policy")
    sb.ok("check")


def test_generate_refuses_policy_update_on_location_mismatch(sb):
    sb.execstart("/usr/lib/systemd/systemd-pcrlock make-policy --location=760-:940-")
    sb.component("799-seal.conf", "Type=raw\nPCR=15\nText=x\n")
    r = sb.run("generate")
    assert r.returncode == 1
    assert "not updating the policy; the current one stays in place" in r.stderr
    assert (sb.pcrlock_d / "799-seal.pcrlock").exists()
    assert sb.calls("systemctl restart") == []


def test_generate_refuses_policy_update_over_budget(sb):
    variants(sb, "625-shim", ["a"], ["b"], ["c"])
    variants(sb, "630-systemd-boot", ["d"], ["e"], ["f"])
    sb.component("799-seal.conf", "Type=raw\nPCR=15\nText=x\n")
    r = sb.run("generate")
    assert r.returncode == 1
    assert "PCR 4 can take 9 values, more than the 8 a policy can hold" in r.stderr
    assert sb.calls("systemctl restart") == []


def test_policy_none_only_warns(sb):
    variants(sb, "625-shim", ["a"], ["b"], ["c"])
    variants(sb, "630-systemd-boot", ["d"], ["e"], ["f"])
    sb.component("799-seal.conf", "Type=raw\nPCR=15\nText=x\n")
    r = sb.ok("--policy=none", "generate")
    assert "PCR 4 can take 9 values" in r.stderr


def test_policy_mark_refused_over_budget(sb):
    variants(sb, "625-shim", ["a"], ["b"], ["c"])
    variants(sb, "630-systemd-boot", ["d"], ["e"], ["f"])
    sb.component("799-seal.conf", "Type=raw\nPCR=15\nText=x\n")
    r = sb.run("--policy=mark", "generate")
    assert r.returncode == 1
    assert "not updating the policy; the current one stays in place" in r.stderr
    assert sb.calls("systemctl set-property") == []


# --- more than 8 values (nested PolicyORs, systemd 263) -------------------------------

def stub_sbat(version):
    return ("sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n"
            f"systemd-stub,1,The systemd Developers,systemd,{version},https://systemd.io/\n"
            f"systemd-stub.arch,1,Arch Linux,systemd,{version},https://archlinux.org/\n")


def uki(sb, version, name="a.efi", boot="esp"):
    p = sb.root / boot / "EFI/Linux" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(efi.pe_with_sbat(stub_sbat(version)))
    return p


def nine_values(sb):
    variants(sb, "625-shim", ["a"], ["b"], ["c"])
    variants(sb, "630-systemd-boot", ["d"], ["e"], ["f"])
    sb.component("799-seal.conf", "Type=raw\nPCR=15\nText=x\n")


@pytest.mark.parametrize("version", ["263", "263.1", "264~rc1"])
def test_nested_limit(sb, version):
    nine_values(sb)
    uki(sb, version)
    r = sb.ok("check")
    assert check_table(r.stdout)[4] == (9, "ok")
    assert r.stderr == ""
    sb.ok("generate")
    assert sb.calls("systemctl restart") == [
        "systemctl restart systemd-pcrlock-make-policy.service"]


def refused(sb, reason):
    r = sb.run("generate")
    assert r.returncode == 1
    assert "PCR 4 can take 9 values, more than the 8 a policy can hold" in r.stderr
    assert reason in r.stderr
    assert sb.calls("systemctl restart") == []
    r = sb.run("check")
    assert check_table(r.stdout)[4] == (9, "over the limit (max 8)")
    assert reason in r.stderr


@pytest.mark.parametrize("version", ["262.3", "garbage"])
def test_flat_limit_with_old_systemd(sb, version):
    nine_values(sb)
    uki(sb, "263")
    (sb.root / "version").write_text(version)
    refused(sb, "more needs systemd 263")


def test_flat_limit_with_one_old_uki(sb):
    nine_values(sb)
    uki(sb, "263")
    old = uki(sb, "262.3", name="old+3.EFI")
    refused(sb, f"{old} has version 262")


def test_flat_limit_with_old_uki_on_xbootldr(sb):
    nine_values(sb)
    uki(sb, "263")
    old = uki(sb, "262", boot="xbootldr")
    refused(sb, f"{old} has version 262")


@pytest.mark.parametrize("data", [b"not a PE", efi.pe_with_sbat("sbat,1,x\n"),
                                  efi.pe_with_sbatlevel("a", "b")])
def test_flat_limit_with_unreadable_uki(sb, data):
    nine_values(sb)
    p = uki(sb, "263")
    p.write_bytes(data)
    refused(sb, f"{p} has version unknown")


def test_flat_limit_without_uki(sb):
    nine_values(sb)
    refused(sb, "no UKI was found to check")


def test_flat_limit_with_separate_initrd(sb):
    nine_values(sb)
    uki(sb, "263")
    entry = sb.root / "esp/loader/entries/arch.conf"
    entry.parent.mkdir(parents=True)
    entry.write_text("title Arch\nlinux /vmlinuz-linux\ninitrd /initramfs.img\n")
    refused(sb, f"can't be checked for {entry}")


def test_other_loader_entries_keep_nested_limit(sb):
    nine_values(sb)
    uki(sb, "263")
    entry = sb.root / "esp/loader/entries/windows.conf"
    entry.parent.mkdir(parents=True)
    entry.write_text("title Windows\nefi /EFI/Microsoft/Boot/bootmgfw.efi\n")
    assert check_table(sb.ok("check").stdout)[4] == (9, "ok")
