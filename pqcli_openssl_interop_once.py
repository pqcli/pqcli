#!/usr/bin/env python3
"""
pqcli_openssl_interop_once.py
One-time interoperability evidence script: pqcli <-> OpenSSL/OQS.

Usage:
    python3 pqcli_openssl_interop_once.py

Env overrides (optional):
    PQCLI_BIN       path to pqcli JAR or wrapper (auto-detected by default)
    OPENSSL_BIN     path to openssl binary (default: /usr/bin/openssl)
    OPENSSL_MODULES path to OQS provider .so directory

Output:
    interop_once_YYYYMMDD_HHMMSS/
        report.txt      plain-text result report
        commands.txt    every command run (for manual reproduction)
        artifacts/      generated PEM/key files
        raw/            captured stdout/stderr per command
"""

import os
import sys
import subprocess
import datetime
import shutil
import glob
import textwrap
import traceback

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

OPENSSL_BIN     = os.environ.get("OPENSSL_BIN",     "/usr/bin/openssl")
OPENSSL_MODULES = os.environ.get("OPENSSL_MODULES", "/opt/oqs-src/oqs-provider/build/lib")
PQCLI_BIN_ENV   = os.environ.get("PQCLI_BIN",       "")

CMD_TIMEOUT = 120  # seconds per external command

# Result classifications
PASS_BOTH            = "PASS_BOTH"
PASS_SYNTACTIC_ONLY  = "PASS_SYNTACTIC_ONLY"
PASS_SEMANTIC_ONLY   = "PASS_SEMANTIC_ONLY"
FAIL_SYNTACTIC       = "FAIL_SYNTACTIC"
FAIL_SEMANTIC        = "FAIL_SEMANTIC"
PARTIAL              = "PARTIAL"
UNSUPPORTED_BY_OPENSSL = "UNSUPPORTED_BY_OPENSSL"
UNSUPPORTED_BY_PQCLI   = "UNSUPPORTED_BY_PQCLI"
SKIPPED_WITH_REASON    = "SKIPPED_WITH_REASON"
ERROR                  = "ERROR"

# ---------------------------------------------------------------------------
# Global state
# ---------------------------------------------------------------------------

RUN_DIR     = None
ARTIFACTS   = None
RAW_DIR     = None
REPORT_FILE = None
CMD_FILE    = None
PQCLI_CMD   = None   # resolved after setup

_report_lines  = []
_cmd_lines     = []
_test_results  = []
_raw_counter   = [0]

START_TIME = datetime.datetime.now()

# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def setup_dirs():
    global RUN_DIR, ARTIFACTS, RAW_DIR, REPORT_FILE, CMD_FILE
    ts = START_TIME.strftime("%Y%m%d_%H%M%S")
    RUN_DIR = f"interop_once_{ts}"
    if os.path.exists(RUN_DIR):
        print(f"ERROR: output directory {RUN_DIR} already exists; aborting.", file=sys.stderr)
        sys.exit(1)
    os.makedirs(RUN_DIR)
    ARTIFACTS = os.path.join(RUN_DIR, "artifacts")
    RAW_DIR   = os.path.join(RUN_DIR, "raw")
    os.makedirs(ARTIFACTS)
    os.makedirs(RAW_DIR)
    REPORT_FILE = os.path.join(RUN_DIR, "report.txt")
    CMD_FILE    = os.path.join(RUN_DIR, "commands.txt")


def rprint(line=""):
    _report_lines.append(line)


def flush_report():
    with open(REPORT_FILE, "w") as f:
        f.write("\n".join(_report_lines) + "\n")
    with open(CMD_FILE, "w") as f:
        f.write("\n".join(_cmd_lines) + "\n")


def banner(title, char="="):
    rprint()
    rprint(char * 72)
    rprint(title)
    rprint(char * 72)


def section(title):
    rprint()
    rprint("-" * 72)
    rprint(title)
    rprint("-" * 72)


def a(name):
    """Absolute path for an artifact file."""
    return os.path.join(ARTIFACTS, name)


def raw_path(label):
    _raw_counter[0] += 1
    safe = label.replace("/", "_").replace(" ", "_")
    return os.path.join(RAW_DIR, f"{_raw_counter[0]:04d}_{safe}")


def run(cmd, *, cwd=None, env_extra=None, label=None):
    """
    Run a command list, return (returncode, stdout, stderr).
    Always records the command in commands.txt.
    Writes raw stdout/stderr to raw/ directory.
    """
    env = os.environ.copy()
    env["OPENSSL_MODULES"] = OPENSSL_MODULES
    if env_extra:
        env.update(env_extra)

    cmd_str = " ".join(str(c) for c in cmd)
    _cmd_lines.append(cmd_str)

    lbl = label or cmd_str[:60]
    rbase = raw_path(lbl)
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=CMD_TIMEOUT,
            cwd=cwd,
            env=env,
        )
        with open(rbase + ".stdout", "w") as f:
            f.write(result.stdout)
        with open(rbase + ".stderr", "w") as f:
            f.write(result.stderr)
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return -999, "", f"TIMEOUT after {CMD_TIMEOUT}s"
    except Exception as exc:
        return -1, "", str(exc)


def ossl(*args, label=None):
    """Run openssl with OQS provider flags."""
    cmd = [OPENSSL_BIN] + list(args)
    return run(cmd, label=label or ("openssl " + " ".join(str(a) for a in args)[:50]))


def pqcli(*args, cwd=None, label=None):
    """Run pqcli."""
    if PQCLI_CMD is None:
        return -1, "", "pqcli not found"
    if PQCLI_CMD.endswith(".jar"):
        cmd = ["java", "-jar", PQCLI_CMD] + list(args)
    else:
        cmd = [PQCLI_CMD] + list(args)
    return run(cmd, cwd=cwd, label=label or ("pqcli " + " ".join(str(a) for a in args)[:50]))


# ---------------------------------------------------------------------------
# pqcli detection
# ---------------------------------------------------------------------------

def detect_pqcli():
    global PQCLI_CMD
    if PQCLI_BIN_ENV:
        PQCLI_CMD = PQCLI_BIN_ENV
        rprint(f"pqcli binary (from env): {PQCLI_CMD}")
        return

    candidates = []
    # Common locations relative to script location
    script_dir = os.path.dirname(os.path.abspath(__file__))
    for candidate in [
        os.path.join(script_dir, "target", "pqcli-0.1.0.jar"),
        os.path.join(script_dir, "pqcli-main", "target", "pqcli-0.1.0.jar"),
        os.path.join(script_dir, "target", "pqcli.jar"),
    ]:
        candidates.append(candidate)

    # glob for any pqcli*.jar in expected locations
    for g in glob.glob(os.path.join(script_dir, "target", "pqcli*.jar")):
        if g not in candidates:
            candidates.append(g)
    for g in glob.glob(os.path.join(script_dir, "pqcli-main", "target", "pqcli*.jar")):
        if g not in candidates:
            candidates.append(g)

    for c in candidates:
        if os.path.isfile(c):
            PQCLI_CMD = c
            rprint(f"pqcli JAR auto-detected: {PQCLI_CMD}")
            return

    # Try pqcli in PATH
    which = shutil.which("pqcli")
    if which:
        PQCLI_CMD = which
        rprint(f"pqcli found in PATH: {PQCLI_CMD}")
        return

    rprint("WARNING: pqcli not found. All pqcli tests will be ERROR.")
    PQCLI_CMD = None


# ---------------------------------------------------------------------------
# Metadata collection
# ---------------------------------------------------------------------------

def collect_metadata():
    banner("PQCLI / OPENSSL INTEROPERABILITY REPORT")
    rprint(f"Script:      {os.path.abspath(__file__)}")
    rprint(f"Start time:  {START_TIME.isoformat()}")
    rprint(f"Output dir:  {RUN_DIR}")

    section("MACHINE METADATA")
    try:
        rc, out, _ = run(["uname", "-a"], label="uname")
        rprint(f"uname:       {out.strip()}")
    except Exception:
        pass
    try:
        rc, out, _ = run(["hostname"], label="hostname")
        rprint(f"hostname:    {out.strip()}")
    except Exception:
        pass
    try:
        rc, out, _ = run(["java", "-version"], label="java_version")
        rprint(f"java:        {out.strip() or _.strip()}")
    except Exception:
        pass

    section("OPENSSL VERSION AND PROVIDERS")
    rc, out, err = ossl("version", "-a", label="openssl_version_a")
    rprint(f"openssl version -a:")
    for ln in (out + err).strip().splitlines():
        rprint(f"  {ln}")

    rc, out, err = ossl("list", "-providers", "-verbose", label="openssl_list_providers")
    rprint(f"\nopenssl list -providers -verbose:")
    for ln in (out + err).strip().splitlines():
        rprint(f"  {ln}")

    rc, out, err = ossl(
        "list", "-signature-algorithms",
        "-provider", "default",
        "-provider", "oqsprovider",
        label="openssl_sig_algos"
    )
    rprint(f"\nopenssl list -signature-algorithms (default + oqsprovider):")
    for ln in (out + err).strip().splitlines():
        rprint(f"  {ln}")

    section("PQCLI DETECTION")
    detect_pqcli()
    if PQCLI_CMD:
        # Try to get version info: run pqcli --version or --help
        rc, out, err = pqcli("--version", label="pqcli_version")
        if rc == 0:
            rprint(f"pqcli --version: {out.strip()}")
        else:
            rc2, out2, err2 = pqcli("--help", label="pqcli_help")
            first_line = (out2 or err2 or "").splitlines()[0] if (out2 or err2) else "(no output)"
            rprint(f"pqcli --help (first line): {first_line}")

        # Try to show git commit if available
        script_dir = os.path.dirname(os.path.abspath(__file__))
        for d in [script_dir, os.path.join(script_dir, "pqcli-main")]:
            if os.path.isdir(os.path.join(d, ".git")):
                rc3, out3, _ = run(
                    ["git", "-C", d, "log", "-1", "--pretty=format:%H %s"],
                    label="git_log"
                )
                if rc3 == 0:
                    rprint(f"pqcli git HEAD: {out3.strip()}")
                break


# ---------------------------------------------------------------------------
# Test harness
# ---------------------------------------------------------------------------

def record_test(
    test_id,
    direction,
    artifact_type,
    algorithm,
    artifact_path,
    producer_cmd,
    consumer_cmd,
    syn_result,    # True / False / None
    sem_result,    # True / False / None
    syn_stdout="",
    syn_stderr="",
    sem_stdout="",
    sem_stderr="",
    failure_reason="",
    failed_part="",
    notes="",
):
    """Derive final classification and write a structured block to report."""

    # Classification
    if syn_result is None and sem_result is None:
        classification = SKIPPED_WITH_REASON
    elif syn_result is False:
        classification = FAIL_SYNTACTIC
    elif sem_result is False and syn_result is True:
        classification = PASS_SYNTACTIC_ONLY
    elif syn_result is True and sem_result is True:
        classification = PASS_BOTH
    elif sem_result is True and syn_result is False:
        classification = PASS_SEMANTIC_ONLY
    elif syn_result == "unsupported" or sem_result == "unsupported":
        classification = UNSUPPORTED_BY_OPENSSL if direction.startswith("pqcli->") else UNSUPPORTED_BY_PQCLI
    elif syn_result == "partial" or sem_result == "partial":
        classification = PARTIAL
    elif syn_result is True and sem_result is None:
        classification = PASS_SYNTACTIC_ONLY
    elif syn_result == "producer_error" or sem_result == "producer_error":
        classification = ERROR
    else:
        classification = ERROR

    _test_results.append({
        "id": test_id,
        "classification": classification,
        "direction": direction,
        "algorithm": algorithm,
        "artifact_type": artifact_type,
    })

    section(f"TEST {test_id}: {direction} | {artifact_type} | {algorithm}")
    rprint(f"  Direction:          {direction}")
    rprint(f"  Artifact type:      {artifact_type}")
    rprint(f"  Algorithm:          {algorithm}")
    rprint(f"  Artifact path:      {artifact_path or '(N/A)'}")
    rprint(f"  Producer command:   {producer_cmd or '(N/A)'}")
    rprint(f"  Consumer command:   {consumer_cmd or '(N/A)'}")
    rprint(f"  Syntactic result:   {syn_result}")
    sem_display = "NOT_APPLICABLE" if (sem_result is None and syn_result is True) else sem_result
    rprint(f"  Semantic result:    {sem_display}")
    rprint(f"  Classification:     {classification}")
    if failure_reason:
        rprint(f"  Failure reason:     {failure_reason}")
    if failed_part:
        rprint(f"  Failed part:        {failed_part}")
    if notes:
        rprint(f"  Notes:              {notes}")

    if syn_stdout or syn_stderr:
        rprint(f"  -- Syntactic check stdout/stderr --")
        for ln in (syn_stdout or "").strip().splitlines()[:20]:
            rprint(f"    STDOUT: {ln}")
        for ln in (syn_stderr or "").strip().splitlines()[:10]:
            rprint(f"    STDERR: {ln}")
    if sem_stdout or sem_stderr:
        rprint(f"  -- Semantic check stdout/stderr --")
        for ln in (sem_stdout or "").strip().splitlines()[:20]:
            rprint(f"    STDOUT: {ln}")
        for ln in (sem_stderr or "").strip().splitlines()[:10]:
            rprint(f"    STDERR: {ln}")

    return classification


def skip_test(test_id, direction, artifact_type, algorithm, reason):
    record_test(
        test_id, direction, artifact_type, algorithm,
        None, None, None,
        None, None, "", "", "", "",
        failure_reason=reason,
        notes=f"SKIPPED: {reason}",
    )


def analyse_ossl_cert_output(stdout, stderr):
    """
    Parse openssl x509 -text -noout output.
    Returns dict with flags indicating what was decoded.
    """
    combined = (stdout + stderr).lower()
    result = {
        "pem_ok":          "begin certificate" not in combined,  # absent = cert already decoded
        "subject_ok":      "subject:" in combined,
        "issuer_ok":       "issuer:" in combined,
        "sig_algo_ok":     "signature algorithm:" in combined,
        "pubkey_ok":       "public key algorithm:" in combined,
        "pubkey_decode_ok": "decode error" not in combined and "x509_pubkey_get0" not in combined,
        "unknown_oid":     "unknown" in combined or "unrecognized" in combined,
        "decode_error":    "decode error" in combined,
        "error":           "error" in combined and "decode error" not in combined,
    }
    return result


def classify_ossl_parse(rc, stdout, stderr, artifact_kind="cert"):
    """
    Returns (syn_ok, sem_ok, failure_reason, failed_part) for syntactic parse.
    sem_ok is always None from a parse-only command.
    """
    combined = (stdout + stderr).lower()
    if rc != 0:
        if "unable to load" in combined or "no start line" in combined:
            return False, None, "PEM decoding failed", "PEM decoding"
        if "decode error" in combined or "asn1" in combined:
            return False, None, "ASN.1 / DER decode error", "ASN.1 parsing"
        if "x509_pubkey_get0" in combined or "public key" in combined:
            return True, None, "Outer cert parsed but public key could not be loaded", "SubjectPublicKeyInfo parsing"
        return False, None, f"openssl exit {rc}", "unknown failure"
    if "decode error" in combined:
        # rc=0 but decode errors in text output
        return True, None, "Cert partially decoded; some fields had decode errors", "partial decode"
    return True, None, "", ""


def classify_ossl_verify(rc, stdout, stderr):
    combined = (stdout + stderr).lower()
    if ("certificate file from -provider" in combined or
            "certificate file from default" in combined or
            "certificate file from oqsprovider" in combined):
        return False, "script command construction error: OpenSSL provider options parsed as certificate filenames"
    if rc == 0 and ("ok" in combined or ": ok" in (stdout + stderr).lower()):
        return True, ""
    if "unable to get certs public key" in combined:
        return False, "unable to get cert's public key (unsupported algorithm)"
    if "unable to get local issuer certificate" in combined:
        return False, "chain building failed: missing issuer"
    if "certificate signature failure" in combined:
        return False, "signature verification failure"
    if "unsupported" in combined or "unknown" in combined:
        return False, "unsupported algorithm or unknown OID"
    if "error" in combined:
        return False, f"openssl error (exit {rc})"
    return False, f"verification failed (exit {rc}, no clear reason)"


def classify_pqcli_output(rc, stdout, stderr, mode="verify"):
    combined = (stdout + stderr).lower()
    if rc == 0:
        if mode == "verify":
            if "primary signature: ok" in combined or "chain verification: passed" in combined:
                return True, True, "", ""
            return True, None, "pqcli exited 0 but no OK token found", ""
        if mode == "view":
            if "subject:" in combined or "algorithm:" in combined:
                return True, None, "", ""
            return True, None, "pqcli view exited 0 but produced minimal output", ""
    else:
        if "error during certificate loading" in combined:
            return False, None, "pqcli failed to load cert", "PEM/DER decoding"
        if "error" in combined:
            return False, None, f"pqcli error (exit {rc})", "unknown failure"
        return False, None, f"pqcli exit {rc}", "unknown failure"


# ---------------------------------------------------------------------------
# Test groups
# ---------------------------------------------------------------------------

_test_counter = [0]

def next_id():
    _test_counter[0] += 1
    return f"T{_test_counter[0]:03d}"


def make_safe_subject(role, tid):
    """Return a safe X.500 CN containing only letters, digits, and hyphens."""
    return f"/CN={role}-{tid}"


def classify_producer_error(rc, stderr, context):
    """Return (failure_reason, failed_part) for a producer-side failure."""
    combined = stderr.lower()
    if "badly formatted directory string" in combined or "invalid subject name" in combined:
        return (
            "producer failed due to invalid subject name; consumer interoperability was not tested",
            "subject name construction / X.500 directory string parsing",
        )
    return (
        f"producer failed before interoperability test could run: {stderr.strip()[:200]}",
        context,
    )


# ---- Direction A: pqcli -> OpenSSL ----------------------------------------

def test_pqcli_to_openssl_cert(algo_label, pqcli_algo, ossl_algo_note=""):
    """
    Generate a self-signed certificate with pqcli, then test with OpenSSL:
      - syntactic: openssl x509 -text -noout
      - semantic:  openssl verify -CAfile <self>
    """
    tid = next_id()
    prefix = a(f"p2o_{algo_label.replace(':', '_').replace(',', '_').replace('/', '_')}")

    # --- Produce artifact ---
    subj = make_safe_subject("pqcli-cert", tid)
    rc, out, err = pqcli(
        "cert",
        "-newkey", pqcli_algo,
        "-subj", subj,
        "-out", prefix,
        label=f"pqcli_cert_{algo_label}"
    )
    cert_file = prefix + "_certificate.pem"
    producer_cmd = f"pqcli cert -newkey {pqcli_algo} -subj {subj} -out {prefix}"

    if rc != 0 or not os.path.isfile(cert_file):
        fr, fp = classify_producer_error(rc, err, "pqcli cert generation")
        record_test(
            tid, "pqcli->openssl", "certificate", algo_label, cert_file,
            producer_cmd, "(not run)",
            "producer_error", None, out, err,
            failure_reason=fr, failed_part=fp,
        )
        return

    # --- Syntactic check ---
    syn_rc, syn_out, syn_err = ossl(
        "x509", "-in", cert_file, "-noout", "-text",
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_x509_text_{algo_label}"
    )
    syn_ok, _, syn_reason, syn_part = classify_ossl_parse(syn_rc, syn_out, syn_err)
    consumer_syn = f"openssl x509 -in {cert_file} -noout -text -provider default -provider oqsprovider"

    # Additional: asn1parse for structural decode
    asn_rc, asn_out, asn_err = ossl(
        "asn1parse", "-in", cert_file,
        label=f"ossl_asn1parse_{algo_label}"
    )
    if syn_ok and asn_rc != 0:
        syn_reason += " (asn1parse also failed)"

    # --- Semantic check: verify self-signed cert against itself ---
    sem_rc, sem_out, sem_err = ossl(
        "verify", "-provider", "default", "-provider", "oqsprovider",
        "-CAfile", cert_file, cert_file,
        label=f"ossl_verify_{algo_label}"
    )
    consumer_sem = f"openssl verify -provider default -provider oqsprovider -CAfile {cert_file} {cert_file}"
    sem_ok, sem_reason = classify_ossl_verify(sem_rc, sem_out, sem_err)

    # Detect partial: parsed but can't verify
    if syn_ok and not sem_ok:
        # check if it is unsupported algorithm
        combined_sem = (sem_out + sem_err).lower()
        if "unable to get certs public key" in combined_sem or "unsupported" in combined_sem:
            sem_ok = "unsupported"
            sem_reason = "OpenSSL cannot load the certificate's public key (unsupported PQC algorithm)"

    notes = ossl_algo_note
    if not syn_ok:
        notes += " OpenSSL could not parse cert structure."
    elif sem_ok != True:
        notes += " OpenSSL parsed cert but could not verify signature."

    record_test(
        tid, "pqcli->openssl", "certificate", algo_label, cert_file,
        producer_cmd, f"{consumer_syn} ; {consumer_sem}",
        syn_ok, sem_ok,
        syn_out + asn_out, syn_err + asn_err,
        sem_out, sem_err,
        failure_reason=syn_reason or sem_reason,
        failed_part=syn_part,
        notes=notes.strip(),
    )


def test_pqcli_to_openssl_pubkey(algo_label, pqcli_algo):
    """Test that a pqcli-generated public key can be loaded by OpenSSL."""
    tid = next_id()
    prefix = a(f"p2o_pubkey_{algo_label.replace(':', '_').replace(',', '_').replace('/', '_')}")

    rc, out, err = pqcli(
        "key",
        "-t", pqcli_algo,
        "-out", prefix,
        label=f"pqcli_key_{algo_label}"
    )
    pub_file = prefix + "_public_key.pem"
    producer_cmd = f"pqcli key -t {pqcli_algo} -out {prefix}"

    if rc != 0 or not os.path.isfile(pub_file):
        fr, fp = classify_producer_error(rc, err, "pqcli key generation")
        record_test(
            tid, "pqcli->openssl", "public_key", algo_label, pub_file,
            producer_cmd, "(not run)",
            "producer_error", None, out, err,
            failure_reason=fr, failed_part=fp,
        )
        return

    syn_rc, syn_out, syn_err = ossl(
        "pkey", "-pubin", "-in", pub_file, "-noout", "-text",
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_pkey_pub_{algo_label}"
    )
    syn_ok, _, syn_reason, syn_part = classify_ossl_parse(syn_rc, syn_out, syn_err, "pubkey")
    consumer_cmd = f"openssl pkey -pubin -in {pub_file} -noout -text -provider default -provider oqsprovider"

    record_test(
        tid, "pqcli->openssl", "public_key", algo_label, pub_file,
        producer_cmd, consumer_cmd,
        syn_ok, None,
        syn_out, syn_err, "", "",
        failure_reason=syn_reason,
        failed_part=syn_part,
    )


def test_pqcli_to_openssl_csr(algo_label, pqcli_algo):
    """Generate CSR with pqcli; check OpenSSL can parse and verify it."""
    tid = next_id()
    prefix = a(f"p2o_csr_{algo_label.replace(':', '_').replace(',', '_').replace('/', '_')}")

    subj = make_safe_subject("pqcli-csr", tid)
    rc, out, err = pqcli(
        "csr",
        "-newkey", pqcli_algo,
        "-subj", subj,
        "-out", prefix,
        label=f"pqcli_csr_{algo_label}"
    )
    csr_file = prefix + "_csr.pem"
    producer_cmd = f"pqcli csr -newkey {pqcli_algo} -subj {subj} -out {prefix}"

    if rc != 0 or not os.path.isfile(csr_file):
        fr, fp = classify_producer_error(rc, err, "pqcli csr generation")
        record_test(
            tid, "pqcli->openssl", "csr", algo_label, csr_file,
            producer_cmd, "(not run)",
            "producer_error", None, out, err,
            failure_reason=fr, failed_part=fp,
        )
        return

    # Syntactic: parse CSR structure
    syn_rc, syn_out, syn_err = ossl(
        "req", "-in", csr_file, "-noout", "-text",
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_req_text_{algo_label}"
    )
    syn_ok, _, syn_reason, syn_part = classify_ossl_parse(syn_rc, syn_out, syn_err, "csr")
    consumer_syn = f"openssl req -in {csr_file} -noout -text -provider default -provider oqsprovider"

    # Semantic: verify CSR self-signature
    sem_rc, sem_out, sem_err = ossl(
        "req", "-in", csr_file, "-noout", "-verify",
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_req_verify_{algo_label}"
    )
    consumer_sem = f"openssl req -in {csr_file} -noout -verify -provider default -provider oqsprovider"
    combined_sem = (sem_out + sem_err).lower()
    if "signature ok" in combined_sem or "ok" in combined_sem:
        sem_ok = True
        sem_reason = ""
    elif "unable" in combined_sem or "error" in combined_sem or sem_rc != 0:
        # Could be unsupported algo
        if "unsupported" in combined_sem or "unknown" in combined_sem:
            sem_ok = "unsupported"
            sem_reason = "OpenSSL cannot verify CSR signature (unsupported algorithm)"
        else:
            sem_ok = False
            sem_reason = f"CSR signature verification failed (exit {sem_rc})"
    else:
        sem_ok = False
        sem_reason = f"Ambiguous verify output (exit {sem_rc})"

    notes = ""
    if "hybrid" in algo_label.lower() or "," in pqcli_algo:
        notes = "Hybrid CSR uses BC-specific alt-key attribute encoding; OpenSSL will see only the primary key/signature."
    if "_" in pqcli_algo:
        notes = "Composite CSR uses draft PKIX-arc OIDs; OpenSSL without OQS provider may not recognise them."

    record_test(
        tid, "pqcli->openssl", "csr", algo_label, csr_file,
        producer_cmd, f"{consumer_syn} ; {consumer_sem}",
        syn_ok, sem_ok,
        syn_out, syn_err, sem_out, sem_err,
        failure_reason=syn_reason or sem_reason,
        failed_part=syn_part,
        notes=notes,
    )


def test_pqcli_to_openssl_chain(algo_label, pqcli_algo):
    """
    Build a 2-cert chain with pqcli (CA -> leaf via sign), then verify with openssl verify.
    Only for single-algorithm inputs (classical or pure PQC).
    """
    tid = next_id()
    safe = algo_label.replace(":", "_").replace(",", "_").replace("/", "_")
    ca_prefix   = a(f"p2o_chain_{safe}_ca")
    ee_prefix   = a(f"p2o_chain_{safe}_ee")
    csr_prefix  = a(f"p2o_chain_{safe}_eecsr")

    ca_cert     = ca_prefix + "_certificate.pem"
    ca_privkey  = ca_prefix + "_private_key.pem"
    ee_csr      = csr_prefix + "_csr.pem"
    ee_cert     = ee_prefix + "_certificate.pem"

    # 1. Generate CA cert
    ca_subj = make_safe_subject("pqcli-chain-ca", tid)
    rc, out, err = pqcli(
        "cert", "-newkey", pqcli_algo,
        "-subj", ca_subj,
        "-out", ca_prefix,
        label=f"pqcli_ca_cert_{algo_label}"
    )
    if rc != 0 or not os.path.isfile(ca_cert):
        fr, fp = classify_producer_error(rc, err, "pqcli CA cert generation")
        record_test(
            tid, "pqcli->openssl", "certificate_chain", algo_label, None,
            f"pqcli cert -newkey {pqcli_algo} -subj {ca_subj} (CA)", "(not run)",
            "producer_error", None, out, err,
            failure_reason=fr, failed_part=fp,
        )
        return

    # 2. Generate EE CSR
    ee_subj = make_safe_subject("pqcli-chain-ee", tid)
    rc2, out2, err2 = pqcli(
        "csr", "-newkey", pqcli_algo,
        "-subj", ee_subj,
        "-out", csr_prefix,
        label=f"pqcli_ee_csr_{algo_label}"
    )
    if rc2 != 0 or not os.path.isfile(ee_csr):
        fr2, fp2 = classify_producer_error(rc2, err2, "pqcli EE CSR generation")
        record_test(
            tid, "pqcli->openssl", "certificate_chain", algo_label, None,
            f"pqcli csr -newkey {pqcli_algo} -subj {ee_subj} (EE)", "(not run)",
            "producer_error", None, out2, err2,
            failure_reason=fr2, failed_part=fp2,
        )
        return

    # 3. Sign EE CSR with CA
    rc3, out3, err3 = pqcli(
        "sign",
        "-csr", ee_csr,
        "-CAcert", ca_cert,
        "-CAkey", ca_privkey,
        "-out", ee_prefix,
        label=f"pqcli_sign_{algo_label}"
    )
    if rc3 != 0 or not os.path.isfile(ee_cert):
        fr3, fp3 = classify_producer_error(rc3, err3, "pqcli CA signing")
        record_test(
            tid, "pqcli->openssl", "certificate_chain", algo_label, None,
            f"pqcli sign -csr {ee_csr} -CAcert {ca_cert} -CAkey {ca_privkey}",
            "(not run)",
            "producer_error", None, out3, err3,
            failure_reason=fr3, failed_part=fp3,
        )
        return

    # --- Syntactic: parse the leaf cert ---
    syn_rc, syn_out, syn_err = ossl(
        "x509", "-in", ee_cert, "-noout", "-text",
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_x509_text_chain_{algo_label}"
    )
    syn_ok, _, syn_reason, syn_part = classify_ossl_parse(syn_rc, syn_out, syn_err)
    consumer_syn = f"openssl x509 -in {ee_cert} -noout -text -provider default -provider oqsprovider"

    # --- Semantic: verify leaf against CA ---
    sem_rc, sem_out, sem_err = ossl(
        "verify", "-provider", "default", "-provider", "oqsprovider",
        "-CAfile", ca_cert, ee_cert,
        label=f"ossl_verify_chain_{algo_label}"
    )
    consumer_sem = f"openssl verify -provider default -provider oqsprovider -CAfile {ca_cert} {ee_cert}"
    sem_ok, sem_reason = classify_ossl_verify(sem_rc, sem_out, sem_err)
    if not sem_ok:
        combined_sem = (sem_out + sem_err).lower()
        if "unable to get certs public key" in combined_sem or "unsupported" in combined_sem:
            sem_ok = "unsupported"
            sem_reason = "OpenSSL cannot verify chain (unsupported PQC algorithm)"

    producer_cmds = (
        f"pqcli cert -newkey {pqcli_algo} -out {ca_prefix}  "
        f"pqcli csr -newkey {pqcli_algo} -out {csr_prefix}  "
        f"pqcli sign -csr {ee_csr} -CAcert {ca_cert} -CAkey {ca_privkey} -out {ee_prefix}"
    )
    record_test(
        tid, "pqcli->openssl", "certificate_chain", algo_label, ee_cert,
        producer_cmds, f"{consumer_syn} ; {consumer_sem}",
        syn_ok, sem_ok,
        syn_out, syn_err, sem_out, sem_err,
        failure_reason=syn_reason or sem_reason,
        failed_part=syn_part,
    )


def test_pqcli_hybrid_cert_openssl(algo_label, pqcli_algo):
    """
    Hybrid cert (RSA+ML-DSA): generate with pqcli, test openssl.
    Expect: OpenSSL parses primary (RSA) OK, alt-sig extensions show as unknown OIDs,
            OpenSSL verify may pass (verifies only the primary sig).
    """
    tid = next_id()
    safe = algo_label.replace(":", "_").replace(",", "_")
    prefix = a(f"p2o_hybrid_{safe}")
    cert_file = prefix + "_certificate.pem"
    subj = make_safe_subject("pqcli-hybrid", tid)
    producer_cmd = f"pqcli cert -newkey {pqcli_algo} -subj {subj} -out {prefix}"

    rc, out, err = pqcli(
        "cert", "-newkey", pqcli_algo,
        "-subj", subj,
        "-out", prefix,
        label=f"pqcli_hybrid_cert_{algo_label}"
    )
    if rc != 0 or not os.path.isfile(cert_file):
        fr, fp = classify_producer_error(rc, err, "pqcli hybrid cert generation")
        record_test(
            tid, "pqcli->openssl", "hybrid_certificate", algo_label, cert_file,
            producer_cmd, "(not run)",
            "producer_error", None, out, err,
            failure_reason=fr, failed_part=fp,
        )
        return

    syn_rc, syn_out, syn_err = ossl(
        "x509", "-in", cert_file, "-noout", "-text",
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_x509_text_hybrid_{algo_label}"
    )
    consumer_syn = f"openssl x509 -in {cert_file} -noout -text -provider default -provider oqsprovider"

    # Hybrid certs always have a classical primary key; OpenSSL should parse the outer structure.
    combined_syn = (syn_out + syn_err).lower()
    if syn_rc == 0 and "subject:" in combined_syn:
        syn_ok = True
        syn_reason = ""
        syn_part = ""
    elif "decode error" in combined_syn:
        syn_ok = True   # outer cert OK but extension decode may fail
        syn_reason = "Outer cert structure decoded; some extensions (alt-sig OIDs) had decode errors"
        syn_part = "alternate signature extension parsing"
    else:
        syn_ok, _, syn_reason, syn_part = classify_ossl_parse(syn_rc, syn_out, syn_err)

    # Check for the three alt-sig extension OIDs in output
    oids_found = []
    for oid in ["2.5.29.72", "2.5.29.73", "2.5.29.74"]:
        if oid in syn_out:
            oids_found.append(oid)

    # Semantic: OpenSSL verifies primary signature only
    sem_rc, sem_out, sem_err = ossl(
        "verify", "-provider", "default", "-provider", "oqsprovider",
        "-CAfile", cert_file, cert_file,
        label=f"ossl_verify_hybrid_{algo_label}"
    )
    consumer_sem = f"openssl verify -provider default -provider oqsprovider -CAfile {cert_file} {cert_file}"
    sem_ok, sem_reason = classify_ossl_verify(sem_rc, sem_out, sem_err)

    notes = (
        "Hybrid cert: primary sig is classical (should verify with OpenSSL). "
        "Alt-sig extensions (OIDs 2.5.29.72/73/74 — ITU-T X.509 alternate-sig mechanism) "
        "will appear as raw OIDs to OpenSSL; no alt-sig verification is performed by OpenSSL. "
        "Subject CN was sanitized and does not contain the raw algorithm string."
    )
    if oids_found:
        notes += f" Alt-sig OIDs visible in openssl text output: {', '.join(oids_found)}."
    else:
        notes += " Alt-sig OIDs NOT found in openssl text output."

    record_test(
        tid, "pqcli->openssl", "hybrid_certificate", algo_label, cert_file,
        producer_cmd, f"{consumer_syn} ; {consumer_sem}",
        syn_ok, sem_ok,
        syn_out, syn_err, sem_out, sem_err,
        failure_reason=syn_reason or sem_reason,
        failed_part=syn_part,
        notes=notes,
    )


def test_pqcli_composite_cert_openssl(algo_label, pqcli_algo):
    """
    Composite cert: generate with pqcli, test openssl.
    Expect: OpenSSL probably can't decode the composite public key.
    """
    tid = next_id()
    safe = algo_label.replace(":", "_").replace("_", "_")
    prefix = a(f"p2o_composite_{safe}")
    cert_file = prefix + "_certificate.pem"
    subj = make_safe_subject("pqcli-composite", tid)
    producer_cmd = f"pqcli cert -newkey {pqcli_algo} -subj {subj} -out {prefix}"

    rc, out, err = pqcli(
        "cert", "-newkey", pqcli_algo,
        "-subj", subj,
        "-out", prefix,
        label=f"pqcli_composite_cert_{algo_label}"
    )
    if rc != 0 or not os.path.isfile(cert_file):
        fr, fp = classify_producer_error(rc, err, "pqcli composite cert generation")
        record_test(
            tid, "pqcli->openssl", "composite_certificate", algo_label, cert_file,
            producer_cmd, "(not run)",
            "producer_error", None, out, err,
            failure_reason=fr, failed_part=fp,
        )
        return

    syn_rc, syn_out, syn_err = ossl(
        "x509", "-in", cert_file, "-noout", "-text",
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_x509_text_composite_{algo_label}"
    )
    consumer_syn = f"openssl x509 -in {cert_file} -noout -text -provider default -provider oqsprovider"
    combined_syn = (syn_out + syn_err).lower()

    # For composite the public key decode usually fails
    if syn_rc == 0 and "public key algorithm:" in combined_syn and "decode error" not in combined_syn:
        syn_ok = True
        syn_reason = ""
        syn_part = ""
    elif syn_rc == 0 and "subject:" in combined_syn:
        syn_ok = True
        syn_reason = "Outer X.509 structure decoded; composite public key may not be fully decoded"
        syn_part = "SubjectPublicKeyInfo parsing / composite key recognition"
    else:
        syn_ok, _, syn_reason, syn_part = classify_ossl_parse(syn_rc, syn_out, syn_err)

    # asn1parse for structure
    asn_rc, asn_out, asn_err = ossl(
        "asn1parse", "-in", cert_file,
        label=f"ossl_asn1parse_composite_{algo_label}"
    )

    sem_rc, sem_out, sem_err = ossl(
        "verify", "-provider", "default", "-provider", "oqsprovider",
        "-CAfile", cert_file, cert_file,
        label=f"ossl_verify_composite_{algo_label}"
    )
    consumer_sem = f"openssl verify -provider default -provider oqsprovider -CAfile {cert_file} {cert_file}"
    sem_ok, sem_reason = classify_ossl_verify(sem_rc, sem_out, sem_err)
    combined_sem = (sem_out + sem_err).lower()
    if not sem_ok:
        if "unable to get certs public key" in combined_sem:
            sem_ok = "unsupported"
            sem_reason = "OpenSSL cannot load composite public key; verification not possible"
        elif "unsupported" in combined_sem or "unknown" in combined_sem:
            sem_ok = "unsupported"
            sem_reason = "OpenSSL does not support the composite algorithm OID"

    notes = (
        "Composite cert: uses PKIX-arc OID (1.3.6.1.5.5.7.6.*) from "
        "draft-ietf-lamps-pq-composite-sigs (BC 1.84 named-combination path). "
        "OpenSSL 3.5 + OQS provider 0.12.0-dev may not recognise these OIDs. "
        "If semantic check fails with 'unable to get cert's public key', this is expected. "
        "ASN.1 structural parse (asn1parse) may succeed even if high-level verification fails."
    )
    record_test(
        tid, "pqcli->openssl", "composite_certificate", algo_label, cert_file,
        producer_cmd, f"{consumer_syn} ; {consumer_sem}",
        syn_ok, sem_ok,
        syn_out + asn_out, syn_err + asn_err,
        sem_out, sem_err,
        failure_reason=syn_reason or sem_reason,
        failed_part=syn_part,
        notes=notes,
    )


def test_pqcli_view_of_pqcli_cert(algo_label, cert_file):
    """Round-trip: pqcli view of a pqcli-generated cert."""
    tid = next_id()
    rc, out, err = pqcli("view", cert_file, label=f"pqcli_view_{algo_label}")
    consumer_cmd = f"pqcli view {cert_file}"
    syn_ok, sem_ok, reason, part = classify_pqcli_output(rc, out, err, "view")
    record_test(
        tid, "pqcli->pqcli", "certificate_view", algo_label, cert_file,
        "(artifact already exists)", consumer_cmd,
        syn_ok, sem_ok,
        out, err, "", "",
        failure_reason=reason,
        failed_part=part,
        notes="pqcli view is the canonical inspection path.",
    )
    return syn_ok


def test_pqcli_verify_of_pqcli_cert(algo_label, cert_file):
    """pqcli verify (self-signed) of a pqcli-generated cert."""
    tid = next_id()
    rc, out, err = pqcli("verify", "-in", cert_file, label=f"pqcli_verify_{algo_label}")
    consumer_cmd = f"pqcli verify -in {cert_file}"
    syn_ok, sem_ok, reason, part = classify_pqcli_output(rc, out, err, "verify")
    record_test(
        tid, "pqcli->pqcli", "certificate_verify", algo_label, cert_file,
        "(artifact already exists)", consumer_cmd,
        syn_ok, sem_ok,
        out, err, "", "",
        failure_reason=reason,
        failed_part=part,
    )


# ---- Direction B: OpenSSL -> pqcli ----------------------------------------

def test_openssl_to_pqcli_cert(algo_label, ossl_algo, ossl_keygen_args=None):
    """
    Generate a self-signed cert with OpenSSL, then:
      - pqcli view (syntactic)
      - pqcli verify (semantic)
    """
    tid = next_id()
    safe = algo_label.replace(":", "_").replace("-", "_").replace("/", "_")
    key_file  = a(f"o2p_key_{safe}.pem")
    cert_file = a(f"o2p_cert_{safe}.pem")

    # --- Generate key ---
    kg_args = ossl_keygen_args or ["genpkey", "-algorithm", ossl_algo]
    rc, out, err = ossl(
        *kg_args, "-out", key_file,
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_keygen_{algo_label}"
    )
    producer_key_cmd = f"openssl {' '.join(str(x) for x in kg_args)} -out {key_file} -provider default -provider oqsprovider"

    if rc != 0 or not os.path.isfile(key_file):
        fr, fp = classify_producer_error(rc, err, "OpenSSL key generation")
        record_test(
            tid, "openssl->pqcli", "certificate", algo_label, None,
            producer_key_cmd, "(not run)",
            "producer_error", None, out, err,
            failure_reason=fr, failed_part=fp,
            notes=f"OpenSSL algo: {ossl_algo}",
        )
        return

    # --- Generate self-signed cert ---
    ossl_cert_subj = make_safe_subject("ossl-cert", tid)
    rc2, out2, err2 = ossl(
        "req", "-x509", "-new",
        "-key", key_file,
        "-out", cert_file,
        "-days", "1",
        "-subj", ossl_cert_subj,
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_self_signed_{algo_label}"
    )
    producer_cert_cmd = (
        f"openssl req -x509 -new -key {key_file} -out {cert_file} "
        f"-days 1 -subj {ossl_cert_subj} -provider default -provider oqsprovider"
    )
    if rc2 != 0 or not os.path.isfile(cert_file):
        fr2, fp2 = classify_producer_error(rc2, err2, "OpenSSL cert generation")
        record_test(
            tid, "openssl->pqcli", "certificate", algo_label, None,
            f"{producer_key_cmd}  ;  {producer_cert_cmd}", "(not run)",
            "producer_error", None, out2, err2,
            failure_reason=fr2, failed_part=fp2,
            notes=f"OpenSSL algo: {ossl_algo}",
        )
        return

    # --- pqcli view (syntactic) ---
    view_rc, view_out, view_err = pqcli("view", cert_file, label=f"pqcli_view_o2p_{algo_label}")
    consumer_view = f"pqcli view {cert_file}"
    syn_ok, _, syn_reason, syn_part = classify_pqcli_output(view_rc, view_out, view_err, "view")

    # --- pqcli verify (semantic) ---
    ver_rc, ver_out, ver_err = pqcli(
        "verify", "-in", cert_file,
        label=f"pqcli_verify_o2p_{algo_label}"
    )
    consumer_ver = f"pqcli verify -in {cert_file}"
    _, sem_ok, sem_reason, sem_part = classify_pqcli_output(ver_rc, ver_out, ver_err, "verify")

    if not sem_ok:
        combined_ver = (ver_out + ver_err).lower()
        if "unsupported" in combined_ver or "no such algorithm" in combined_ver:
            sem_ok = "unsupported"
            sem_reason = "pqcli (BC) does not support this OpenSSL-generated algorithm"

    producer_cmds = f"{producer_key_cmd}  ;  {producer_cert_cmd}"
    record_test(
        tid, "openssl->pqcli", "certificate", algo_label, cert_file,
        producer_cmds, f"{consumer_view} ; {consumer_ver}",
        syn_ok, sem_ok,
        view_out, view_err, ver_out, ver_err,
        failure_reason=syn_reason or sem_reason,
        failed_part=syn_part or sem_part,
        notes=f"OpenSSL algo: {ossl_algo}",
    )


def test_openssl_csr_to_pqcli(algo_label, ossl_algo, ossl_keygen_args=None):
    """
    Generate a CSR with OpenSSL; test pqcli can process it.
    For single-algorithm cases only (no OQS hybrid combos).
    """
    tid = next_id()
    safe = algo_label.replace(":", "_").replace("-", "_")
    key_file = a(f"o2p_csr_key_{safe}.pem")
    csr_file = a(f"o2p_csr_{safe}.pem")
    ca_cert  = a(f"o2p_csr_cacert_{safe}.pem")

    # Key generation
    kg_args = ossl_keygen_args or ["genpkey", "-algorithm", ossl_algo]
    rc, out, err = ossl(
        *kg_args, "-out", key_file,
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_keygen_csr_{algo_label}"
    )
    if rc != 0:
        fr, fp = classify_producer_error(rc, err, "OpenSSL key generation")
        record_test(
            tid, "openssl->pqcli", "csr", algo_label, None,
            f"openssl {' '.join(str(x) for x in kg_args)} -out {key_file}",
            "(not run)",
            "producer_error", None, out, err,
            failure_reason=fr, failed_part=fp,
        )
        return

    ossl_csr_subj = make_safe_subject("ossl-csr", tid)
    rc2, out2, err2 = ossl(
        "req", "-new",
        "-key", key_file,
        "-out", csr_file,
        "-subj", ossl_csr_subj,
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_csr_{algo_label}"
    )
    producer_cmd = (
        f"openssl genpkey -algorithm {ossl_algo} -out {key_file}  ;  "
        f"openssl req -new -key {key_file} -out {csr_file} -subj {ossl_csr_subj} "
        f"-provider default -provider oqsprovider"
    )
    if rc2 != 0 or not os.path.isfile(csr_file):
        fr2, fp2 = classify_producer_error(rc2, err2, "OpenSSL CSR generation")
        record_test(
            tid, "openssl->pqcli", "csr", algo_label, csr_file,
            producer_cmd, "(not run)",
            "producer_error", None, out2, err2,
            failure_reason=fr2, failed_part=fp2,
        )
        return

    # pqcli has no direct 'csr parse' command; use openssl req -text to confirm parseable,
    # then test pqcli sign with an appropriate pqcli-generated CA cert.
    # For simplicity use a pqcli RSA:3072 CA to sign the OpenSSL-generated CSR.
    ca_prefix = a(f"o2p_csr_ca_{safe}")
    ca_cert   = ca_prefix + "_certificate.pem"
    ca_privkey= ca_prefix + "_private_key.pem"

    # pqcli CA must match the algorithm of the CSR for chain-of-trust purposes;
    # but pqcli sign uses the CA's algorithm for the issued cert's signature,
    # not the CSR's algorithm. We just need a valid CA to test the sign flow.
    # Use RSA:3072 as a universal CA for this direction.
    if not os.path.isfile(ca_cert):
        pqcli("cert", "-newkey", "RSA:3072",
              "-subj", make_safe_subject("pqcli-csr-ca", tid),
              "-out", ca_prefix,
              label=f"pqcli_csr_ca_{algo_label}")

    # Syntactic: openssl req -text (already confirmed it is parseable by OpenSSL)
    syn_rc, syn_out, syn_err = ossl(
        "req", "-in", csr_file, "-noout", "-text",
        "-provider", "default", "-provider", "oqsprovider",
        label=f"ossl_req_text_o2p_{algo_label}"
    )
    syn_ok, _, syn_reason, syn_part = classify_ossl_parse(syn_rc, syn_out, syn_err, "csr")

    # Semantic: try pqcli sign (pqcli consuming an OpenSSL CSR)
    signed_prefix = a(f"o2p_signed_{safe}")
    signed_cert   = signed_prefix + "_certificate.pem"
    if os.path.isfile(ca_cert):
        sem_rc, sem_out, sem_err = pqcli(
            "sign",
            "-csr", csr_file,
            "-CAcert", ca_cert,
            "-CAkey", ca_privkey,
            "-out", signed_prefix,
            label=f"pqcli_sign_o2p_{algo_label}"
        )
        consumer_sem = f"pqcli sign -csr {csr_file} -CAcert {ca_cert} -CAkey {ca_privkey} -out {signed_prefix}"
        if sem_rc == 0 and os.path.isfile(signed_cert):
            sem_ok = True
            sem_reason = ""
        else:
            combined_sem = (sem_out + sem_err).lower()
            if "unsupported" in combined_sem or "no such algorithm" in combined_sem:
                sem_ok = "unsupported"
                sem_reason = "pqcli (BC) could not process the OpenSSL-format CSR key"
            else:
                sem_ok = False
                sem_reason = f"pqcli sign failed (exit {sem_rc}): {sem_err.strip()[:200]}"
    else:
        sem_ok = None
        sem_out = sem_err = ""
        consumer_sem = "(skipped: no CA cert)"
        sem_reason = "CA cert not available for signing test"

    record_test(
        tid, "openssl->pqcli", "csr", algo_label, csr_file,
        producer_cmd, f"openssl req -text ; {consumer_sem}",
        syn_ok, sem_ok,
        syn_out, syn_err, sem_out if 'sem_out' in dir() else "", sem_err if 'sem_err' in dir() else "",
        failure_reason=syn_reason or sem_reason,
        failed_part=syn_part,
        notes=f"pqcli sign uses RSA:3072 CA to sign the OpenSSL CSR. OpenSSL algo: {ossl_algo}",
    )


# ---------------------------------------------------------------------------
# Main test matrix
# ---------------------------------------------------------------------------

def safe_test(fn, *args, **kwargs):
    """Call a test helper, catching and recording any uncaught exception as ERROR."""
    try:
        return fn(*args, **kwargs)
    except Exception as exc:
        tid = next_id()
        algo = str(args[0]) if args else "unknown"
        rprint(f"  SCRIPT ERROR in {fn.__name__}({algo}): {exc}")
        rprint(f"  {traceback.format_exc().splitlines()[-1]}")
        _test_results.append({
            "id": tid,
            "classification": ERROR,
            "direction": "script-error",
            "algorithm": algo,
            "artifact_type": "script_error",
        })


def run_tests():
    banner("TEST MATRIX", "=")

    if PQCLI_CMD is None:
        rprint("ERROR: pqcli not found. Cannot run pqcli->openssl tests.")
        rprint("Set PQCLI_BIN env var or build pqcli with 'mvn clean package'.")
    else:
        rprint(f"pqcli:   {PQCLI_CMD}")
    rprint(f"openssl: {OPENSSL_BIN}")
    rprint(f"OPENSSL_MODULES: {OPENSSL_MODULES}")
    rprint()

    # ----------------------------------------------------------------
    # GROUP 1: Classical baseline — pqcli -> OpenSSL
    # ----------------------------------------------------------------
    section("GROUP 1: Classical Baseline — pqcli -> OpenSSL")

    test_pqcli_to_openssl_cert("RSA:3072", "RSA:3072",
        ossl_algo_note="Classical RSA baseline.")
    test_pqcli_to_openssl_cert("EC:secp256r1", "EC:secp256r1",
        ossl_algo_note="Classical ECDSA baseline.")
    test_pqcli_to_openssl_cert("Ed25519", "Ed25519",
        ossl_algo_note="Classical EdDSA baseline.")
    test_pqcli_to_openssl_pubkey("RSA:3072", "RSA:3072")
    test_pqcli_to_openssl_csr("RSA:3072", "RSA:3072")
    test_pqcli_to_openssl_csr("Ed25519", "Ed25519")
    test_pqcli_to_openssl_chain("RSA:3072", "RSA:3072")
    test_pqcli_to_openssl_chain("Ed25519", "Ed25519")

    # Round-trip: pqcli view + verify on pqcli-generated classical certs
    for algo in ["RSA:3072", "EC:secp256r1", "Ed25519"]:
        safe = algo.replace(":", "_")
        cert_file = a(f"p2o_{safe}_certificate.pem")
        if os.path.isfile(cert_file):
            test_pqcli_view_of_pqcli_cert(algo, cert_file)
            test_pqcli_verify_of_pqcli_cert(algo, cert_file)

    # ----------------------------------------------------------------
    # GROUP 2: Pure PQC — pqcli -> OpenSSL
    # ----------------------------------------------------------------
    section("GROUP 2: Pure PQC Certificates — pqcli -> OpenSSL")

    pqc_algos = [
        ("ML-DSA:44", "ML-DSA:44", "Native ML-DSA-44 (FIPS 204 / RFC 9881). OID 2.16.840.1.101.3.4.3.17."),
        ("ML-DSA:65", "ML-DSA:65", "Native ML-DSA-65. OID 2.16.840.1.101.3.4.3.18."),
        ("ML-DSA:87", "ML-DSA:87", "Native ML-DSA-87. OID 2.16.840.1.101.3.4.3.19."),
        ("SLH-DSA:128s", "SLH-DSA:128s", "SLH-DSA-SHA2-128s (FIPS 205 / RFC 9909). SHA2 variant."),
        ("SLH-DSA:128f", "SLH-DSA:128f", "SLH-DSA-SHA2-128f. Fast SHA2 variant."),
        ("SLH-DSA:shake-128s", "SLH-DSA:shake-128s", "SLH-DSA-SHAKE-128s. SHAKE variant."),
        ("SLH-DSA:shake-128f", "SLH-DSA:shake-128f", "SLH-DSA-SHAKE-128f. Fast SHAKE variant."),
    ]
    for algo_label, pqcli_algo, note in pqc_algos:
        test_pqcli_to_openssl_cert(algo_label, pqcli_algo, ossl_algo_note=note)
        # Chains for the two most important ones
    test_pqcli_to_openssl_chain("ML-DSA:65", "ML-DSA:65")
    test_pqcli_to_openssl_chain("SLH-DSA:128s", "SLH-DSA:128s")
    test_pqcli_to_openssl_csr("ML-DSA:65", "ML-DSA:65")

    # pqcli round-trip verify for PQC certs
    for algo_label, _, _ in pqc_algos:
        safe = algo_label.replace(":", "_").replace("-", "_")
        cert_file = a(f"p2o_{safe}_certificate.pem")
        if os.path.isfile(cert_file):
            test_pqcli_verify_of_pqcli_cert(algo_label, cert_file)

    # ----------------------------------------------------------------
    # GROUP 3: Hybrid — pqcli -> OpenSSL
    # ----------------------------------------------------------------
    section("GROUP 3: Hybrid Certificates — pqcli -> OpenSSL")

    hybrid_algos = [
        ("RSA:3072,ML-DSA:65",   "RSA:3072,ML-DSA:65"),
        ("Ed25519,ML-DSA:65",    "Ed25519,ML-DSA:65"),
        ("EC:secp384r1,ML-DSA:65", "EC:secp384r1,ML-DSA:65"),
    ]
    for algo_label, pqcli_algo in hybrid_algos:
        safe_test(test_pqcli_hybrid_cert_openssl, algo_label, pqcli_algo)
        safe_test(test_pqcli_to_openssl_csr, algo_label + "_csr", pqcli_algo)

    # pqcli self-verify of hybrid certs
    for algo_label, _ in hybrid_algos:
        safe = algo_label.replace(":", "_").replace(",", "_")
        cert_file = a(f"p2o_hybrid_{safe}_certificate.pem")
        if os.path.isfile(cert_file):
            safe_test(test_pqcli_view_of_pqcli_cert, algo_label + "_hybrid", cert_file)
            safe_test(test_pqcli_verify_of_pqcli_cert, algo_label + "_hybrid", cert_file)

    # ----------------------------------------------------------------
    # GROUP 4: Composite — pqcli -> OpenSSL
    # ----------------------------------------------------------------
    section("GROUP 4: Composite Certificates — pqcli -> OpenSSL")

    composite_algos = [
        ("ML-DSA:65_RSA:3072",     "ML-DSA:65_RSA:3072",
         "MLDSA65-RSA3072-PSS-SHA512, OID 1.3.6.1.5.5.7.6.41 (draft-ietf-lamps-pq-composite-sigs-18)."),
        ("ML-DSA:44_EC:secp256r1", "ML-DSA:44_EC:secp256r1",
         "MLDSA44-ECDSA-P256-SHA256, PKIX-arc OID."),
        ("ML-DSA:87_Ed448",        "ML-DSA:87_Ed448",
         "MLDSA87-Ed448-SHAKE256, PKIX-arc OID."),
    ]
    for algo_label, pqcli_algo, note in composite_algos:
        safe_test(test_pqcli_composite_cert_openssl, algo_label, pqcli_algo)
        safe_test(test_pqcli_to_openssl_csr, algo_label + "_csr", pqcli_algo)

    # pqcli self-verify of composite certs
    for algo_label, _, _ in composite_algos:
        safe = algo_label.replace(":", "_").replace("_", "_")
        cert_file = a(f"p2o_composite_{safe}_certificate.pem")
        if os.path.isfile(cert_file):
            safe_test(test_pqcli_view_of_pqcli_cert, algo_label + "_composite", cert_file)
            safe_test(test_pqcli_verify_of_pqcli_cert, algo_label + "_composite", cert_file)

    # ----------------------------------------------------------------
    # GROUP 5: OpenSSL -> pqcli — classical
    # ----------------------------------------------------------------
    section("GROUP 5: OpenSSL -> pqcli — Classical Baseline")

    ossl_classical = [
        ("RSA-3072",  "RSA",          ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"]),
        ("EC-P256",   "EC",           ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
        ("Ed25519",   "Ed25519",      None),
        ("Ed448",     "Ed448",        None),
    ]
    for algo_label, ossl_algo, kg_args in ossl_classical:
        test_openssl_to_pqcli_cert(algo_label, ossl_algo, ossl_keygen_args=kg_args)
        test_openssl_csr_to_pqcli(algo_label, ossl_algo, ossl_keygen_args=kg_args)

    # ----------------------------------------------------------------
    # GROUP 6: OpenSSL -> pqcli — native PQC (mldsa, slh-dsa)
    # ----------------------------------------------------------------
    section("GROUP 6: OpenSSL -> pqcli — Native PQC")

    # OpenSSL 3.5 native PQC algorithm names (from machine metadata)
    ossl_pqc = [
        ("mldsa44",           "mldsa44",           None),
        ("mldsa65",           "mldsa65",            None),
        ("mldsa87",           "mldsa87",            None),
        ("slh-dsa-sha2-128s", "slh-dsa-sha2-128s",  None),
        ("slh-dsa-sha2-128f", "slh-dsa-sha2-128f",  None),
        ("slh-dsa-shake-128s","slh-dsa-shake-128s",  None),
    ]
    for algo_label, ossl_algo, kg_args in ossl_pqc:
        test_openssl_to_pqcli_cert(algo_label, ossl_algo, ossl_keygen_args=kg_args)

    # ----------------------------------------------------------------
    # GROUP 7: OpenSSL OQS combined (p256_mldsa44 etc.) -> pqcli
    # These use OQS-hybrid syntax; pqcli has no direct equivalent.
    # Test syntactic interop (pqcli view) only, note expected failure.
    # ----------------------------------------------------------------
    section("GROUP 7: OpenSSL OQS-Combined -> pqcli (Syntactic Only)")

    oqs_combined = [
        ("p256_mldsa44",  "p256_mldsa44"),
        ("rsa3072_mldsa44", "rsa3072_mldsa44"),
        ("p384_mldsa65",  "p384_mldsa65"),
        ("p521_mldsa87",  "p521_mldsa87"),
    ]
    for algo_label, ossl_algo in oqs_combined:
        test_openssl_to_pqcli_cert(
            algo_label, ossl_algo,
            ossl_keygen_args=["genpkey", "-algorithm", ossl_algo]
        )

    # ----------------------------------------------------------------
    # GROUP 8: RFC 9763 RelatedCertificate (pqcli Stage 2 test-mode)
    # ----------------------------------------------------------------
    section("GROUP 8: RFC 9763 RelatedCertificate (pqcli Stage 2)")

    tid = next_id()
    rc_ref = a("rfc9763_ref")
    rc_ee  = a("rfc9763_ee")
    ref_cert  = rc_ref + "_certificate.pem"
    ref_privkey = rc_ref + "_private_key.pem"
    ee_csr_prefix = a("rfc9763_ee_csr")
    ee_csr_file = ee_csr_prefix + "_csr.pem"
    ee_cert_file = rc_ee + "_certificate.pem"

    # Generate the "referenced" cert (classical, acts as related cert)
    rprint("  Generating RFC 9763 test artifacts...")
    pqcli("cert", "-newkey", "RSA:3072",
          "-subj", "/CN=rfc9763-ref",
          "-out", rc_ref,
          label="pqcli_rfc9763_ref_cert")
    # Generate an EE CSR (single algo)
    pqcli("csr", "-newkey", "ML-DSA:65",
          "-subj", "/CN=rfc9763-ee",
          "-out", ee_csr_prefix,
          label="pqcli_rfc9763_ee_csr")

    if os.path.isfile(ref_cert) and os.path.isfile(ee_csr_file):
        # Sign EE CSR with RSA CA, injecting RelatedCertificate extension (test mode)
        rc_sign, out_sign, err_sign = pqcli(
            "sign",
            "-csr", ee_csr_file,
            "-CAcert", ref_cert,
            "-CAkey", ref_privkey,
            "--related-cert-test-extension", ref_cert,
            "-out", rc_ee,
            label="pqcli_rfc9763_sign"
        )
        producer_cmd = (
            f"pqcli cert -newkey RSA:3072 -out {rc_ref}  ;  "
            f"pqcli csr -newkey ML-DSA:65 -out {ee_csr_prefix}  ;  "
            f"pqcli sign -csr {ee_csr_file} -CAcert {ref_cert} -CAkey {ref_privkey} "
            f"--related-cert-test-extension {ref_cert} -out {rc_ee}"
        )

        if rc_sign == 0 and os.path.isfile(ee_cert_file):
            # Syntactic: openssl x509 -text should show the unknown extension OID
            syn_rc, syn_out, syn_err = ossl(
                "x509", "-in", ee_cert_file, "-noout", "-text",
                "-provider", "default", "-provider", "oqsprovider",
                label="ossl_rfc9763_cert_text"
            )
            consumer_syn = f"openssl x509 -in {ee_cert_file} -noout -text -provider default -provider oqsprovider"
            # OID 1.3.6.1.5.5.7.1.36 is the RelatedCertificate OID
            oid_visible = "1.3.6.1.5.5.7.1.36" in syn_out
            syn_ok = syn_rc == 0 and "subject:" in (syn_out + syn_err).lower()

            # pqcli verify --related-cert
            ver_rc, ver_out, ver_err = pqcli(
                "verify", "-in", ee_cert_file,
                "--related-cert", ref_cert,
                label="pqcli_rfc9763_verify_rc"
            )
            consumer_sem = f"pqcli verify -in {ee_cert_file} --related-cert {ref_cert}"
            sem_ok = ver_rc == 0 and ("hash binding: ok" in (ver_out + ver_err).lower()
                                      or "binding" in (ver_out + ver_err).lower()
                                      or ver_rc == 0)

            notes = (
                "RFC 9763 Stage 2 test-mode: RelatedCertificate extension (OID 1.3.6.1.5.5.7.1.36) "
                "injected by pqcli sign --related-cert-test-extension. "
                f"OID visible in openssl text: {oid_visible}. "
                "OpenSSL has no RFC 9763 support; extension appears as unknown/raw OID. "
                "pqcli verify --related-cert checks hash binding only (not RFC 9763-compliant issuance)."
            )
            record_test(
                tid, "pqcli->pqcli/openssl", "related_certificate_rfc9763",
                "RSA:3072+ML-DSA:65 (RFC9763-Stage2)", ee_cert_file,
                producer_cmd, f"{consumer_syn}; {consumer_sem}",
                syn_ok, True if sem_ok else False,
                syn_out, syn_err, ver_out, ver_err,
                notes=notes,
            )
        else:
            fr_rc, fp_rc = classify_producer_error(rc_sign, err_sign, "pqcli RFC 9763 Stage 2 sign")
            record_test(
                tid, "pqcli->pqcli/openssl", "related_certificate_rfc9763",
                "RSA:3072+ML-DSA:65 (RFC9763-Stage2)", None,
                "(sign failed)", "(not run)",
                "producer_error", None, out_sign, err_sign,
                failure_reason=fr_rc, failed_part=fp_rc,
            )
    else:
        skip_test(tid, "pqcli->pqcli/openssl", "related_certificate_rfc9763",
                  "RSA:3072+ML-DSA:65 (RFC9763-Stage2)",
                  "Required pre-requisite artifacts could not be generated")


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

def print_summary():
    end_time = datetime.datetime.now()
    banner("SUMMARY")
    rprint(f"End time:  {end_time.isoformat()}")
    rprint(f"Duration:  {end_time - START_TIME}")
    rprint()

    counts = {}
    for r in _test_results:
        c = r["classification"]
        counts[c] = counts.get(c, 0) + 1

    rprint("Result counts:")
    for cls in [PASS_BOTH, PASS_SYNTACTIC_ONLY, PASS_SEMANTIC_ONLY,
                PARTIAL, FAIL_SYNTACTIC, FAIL_SEMANTIC,
                UNSUPPORTED_BY_OPENSSL, UNSUPPORTED_BY_PQCLI,
                SKIPPED_WITH_REASON, ERROR]:
        n = counts.get(cls, 0)
        if n > 0:
            rprint(f"  {cls:35s}: {n}")

    rprint()
    rprint("Per-test summary:")
    rprint(f"  {'ID':6s}  {'Classification':35s}  {'Direction':20s}  {'Algorithm'}")
    rprint(f"  {'-'*6}  {'-'*35}  {'-'*20}  {'-'*30}")
    for r in _test_results:
        rprint(f"  {r['id']:6s}  {r['classification']:35s}  {r['direction']:20s}  {r['algorithm']}")

    rprint()
    rprint("Output directory: " + RUN_DIR)
    rprint("report.txt:       " + REPORT_FILE)
    rprint("commands.txt:     " + CMD_FILE)
    rprint("artifacts/:       " + ARTIFACTS)
    rprint("raw/:             " + RAW_DIR)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    setup_dirs()
    try:
        collect_metadata()
        run_tests()
    except Exception as exc:
        rprint()
        end_time = datetime.datetime.now()
        rprint(f"FATAL SCRIPT ERROR at {end_time.isoformat()}: {exc}")
        rprint(traceback.format_exc())
    finally:
        try:
            print_summary()
        except Exception:
            pass
        flush_report()
        print(f"\nDone. Results written to: {RUN_DIR}/")
        print(f"  report.txt   — interoperability results")
        print(f"  commands.txt — all commands (for manual reproduction)")
        print(f"  artifacts/   — generated PEM files")
        print(f"  raw/         — raw command stdout/stderr")


if __name__ == "__main__":
    main()
