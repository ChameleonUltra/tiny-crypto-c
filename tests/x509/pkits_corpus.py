# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run the vendored NIST PKITS end-entity cases and documented policy settings.

Every *EE.crt fixture under tests/vectors/x509/nist/pkits/certs/ must appear in
pkits_cases.PKITS_EE_CASES. Any missing, added, or disagreeing case fails.
"""
import argparse
import os
from pathlib import Path

from path_corpus import run_path_reader

from pkits_cases import PKITS_EE_CASES

PKITS_VALIDATION_TIME = "20110501000000"

# Keep each indirect CRL and its signer together so a missing fixture cannot
# turn a PKITS result into an "unsupported" result.
INDIRECT_CRL_FIXTURES = {
    "ValidIDPwithindirectCRLTest22EE.crt": ("indirectCRLCA1Cert.crt", "indirectCRLCA1CRL.crl"),
    "InvalidIDPwithindirectCRLTest23EE.crt": ("indirectCRLCA1Cert.crt", "indirectCRLCA1CRL.crl"),
    "ValidIDPwithindirectCRLTest24EE.crt": ("indirectCRLCA1Cert.crt", "indirectCRLCA1CRL.crl"),
    "ValidIDPwithindirectCRLTest25EE.crt": ("indirectCRLCA1Cert.crt", "indirectCRLCA1CRL.crl"),
    "InvalidIDPwithindirectCRLTest26EE.crt": ("indirectCRLCA1Cert.crt", "indirectCRLCA1CRL.crl"),
    "InvalidcRLIssuerTest27EE.crt": ("GoodCACert.crt", "GoodCACRL.crl"),
    "ValidcRLIssuerTest28EE.crt": ("indirectCRLCA3cRLIssuerCert.crt", "indirectCRLCA3cRLIssuerCRL.crl"),
    "ValidcRLIssuerTest29EE.crt": ("indirectCRLCA3cRLIssuerCert.crt", "indirectCRLCA3cRLIssuerCRL.crl"),
    "ValidcRLIssuerTest30EE.crt": ("indirectCRLCA4cRLIssuerCert.crt", "indirectCRLCA4cRLIssuerCRL.crl"),
    "InvalidcRLIssuerTest31EE.crt": ("indirectCRLCA5Cert.crt", "indirectCRLCA5CRL.crl"),
    "InvalidcRLIssuerTest32EE.crt": ("indirectCRLCA5Cert.crt", "indirectCRLCA5CRL.crl"),
    "ValidcRLIssuerTest33EE.crt": ("indirectCRLCA5Cert.crt", "indirectCRLCA5CRL.crl"),
    "InvalidcRLIssuerTest34EE.crt": ("indirectCRLCA5Cert.crt", "indirectCRLCA5CRL.crl"),
}

# Test 35 deliberately names indirectCRL CA6. The NIST archive contains no CA6
# CRL, so the missing-CRL result is part of the test instead of a corpus gap.
INDIRECT_CRL_MISSING = {"InvalidcRLIssuerTest35EE.crt": "indirectCRLCA6CRL.crl"}

INDIRECT_CRL_UNCOVERED = {
    # The distribution point deliberately names the absent CA1x issuer.
    "InvalidIDPwithindirectCRLTest26EE.crt",
    # The supplied Good CA CRL has no indirect issuing distribution point.
    "InvalidcRLIssuerTest27EE.crt",
}

# These fixtures use the certificate issuer as the implicit CRL issuer.
IMPLICIT_CRL_ISSUER = {
    "ValidIDPwithindirectCRLTest22EE.crt",
    "InvalidIDPwithindirectCRLTest23EE.crt",
    "InvalidcRLIssuerTest34EE.crt",
}


# PKITS v1.0 sections 4.8 through 4.12. Each row lists the settings beyond
# the default replay. An empty policy tuple means anyPolicy.
POLICY_OID_PREFIX = "608648016503020130"
REQUIRE_EXPLICIT_POLICY = 1
INHIBIT_MAPPING = 2
INHIBIT_ANY_POLICY = 4
POLICY_VARIANTS = (
    # 4.8.1–4.8.3
    ("ValidCertificatePathTest1", REQUIRE_EXPLICIT_POLICY, (), "valid"),
    ("ValidCertificatePathTest1", REQUIRE_EXPLICIT_POLICY, (1,), "valid"),
    ("ValidCertificatePathTest1", REQUIRE_EXPLICIT_POLICY, (2,), "invalid"),
    ("ValidCertificatePathTest1", REQUIRE_EXPLICIT_POLICY, (1, 2), "valid"),
    ("AllCertificatesNoPoliciesTest2", REQUIRE_EXPLICIT_POLICY, (), "invalid"),
    ("DifferentPoliciesTest3", REQUIRE_EXPLICIT_POLICY, (), "invalid"),
    ("DifferentPoliciesTest3", REQUIRE_EXPLICIT_POLICY, (1, 2), "invalid"),
    # 4.8.6–4.8.20
    ("OverlappingPoliciesTest6", 0, (1,), "valid"),
    ("OverlappingPoliciesTest6", 0, (2,), "invalid"),
    ("AllCertificatesSamePoliciesTest10", 0, (1,), "valid"),
    ("AllCertificatesSamePoliciesTest10", 0, (2,), "valid"),
    ("AllCertificatesanyPolicyTest11", 0, (1,), "valid"),
    ("AllCertificatesSamePoliciesTest13", 0, (1,), "valid"),
    ("AllCertificatesSamePoliciesTest13", 0, (2,), "valid"),
    ("AllCertificatesSamePoliciesTest13", 0, (3,), "valid"),
    ("AnyPolicyTest14", 0, (1,), "valid"),
    ("AnyPolicyTest14", 0, (2,), "invalid"),
    ("UserNoticeQualifierTest18", 0, (1,), "valid"),
    ("UserNoticeQualifierTest18", 0, (2,), "valid"),
    ("CPSPointerQualifierTest20", REQUIRE_EXPLICIT_POLICY, (), "valid"),
    # 4.9.4
    ("ValidrequireExplicitPolicyTest4", 0, (1,), "valid"),
    ("ValidrequireExplicitPolicyTest4", 0, (2,), "invalid"),
    # 4.10.1–4.10.12
    ("ValidPolicyMappingTest1", 0, (1,), "valid"),
    ("ValidPolicyMappingTest1", 0, (2,), "invalid"),
    ("ValidPolicyMappingTest1", INHIBIT_MAPPING, (), "invalid"),
    ("InvalidPolicyMappingTest2", INHIBIT_MAPPING, (), "invalid"),
    ("ValidPolicyMappingTest3", 0, (1,), "invalid"),
    ("ValidPolicyMappingTest3", 0, (2,), "valid"),
    ("ValidPolicyMappingTest5", 0, (1,), "valid"),
    ("ValidPolicyMappingTest5", 0, (6,), "invalid"),
    ("ValidPolicyMappingTest6", 0, (1,), "valid"),
    ("ValidPolicyMappingTest6", 0, (6,), "invalid"),
    ("ValidPolicyMappingTest12", 0, (1,), "valid"),
    ("ValidPolicyMappingTest12", 0, (2,), "valid"),
    # 4.12.3
    ("inhibitAnyPolicyTest3", INHIBIT_ANY_POLICY, (), "invalid"),
)


def check_indirect_crl_fixtures(corpus):
    rows = {row[0]: row for row in PKITS_EE_CASES}
    for ee, (signer, crl) in INDIRECT_CRL_FIXTURES.items():
        _, candidates, crls, _, _, rev_status = rows[ee]
        if signer not in candidates or crl not in crls:
            raise AssertionError(f"PKITS {ee}: indirect CRL signer or CRL is missing")
        if rev_status == "unsupported" and ee not in INDIRECT_CRL_UNCOVERED:
            raise AssertionError(f"PKITS {ee}: indirect CRL result is still unsupported")
        if not (corpus / "certs" / signer).is_file() or not (corpus / "crls" / crl).is_file():
            raise AssertionError(f"PKITS {ee}: listed indirect CRL fixture is absent")
    for ee, crl in INDIRECT_CRL_MISSING.items():
        if (corpus / "crls" / crl).exists():
            raise AssertionError(f"PKITS {ee}: update the intentional missing-CRL case")


def run_case(reader, pkits, ee, candidates, crls, delta, path_status, rev_status, *, flags=0, policies=()):
    environment = {name: value for name, value in os.environ.items()
                   if not name.startswith("TC_X509_")}
    environment["TC_X509_TARGET"] = str(pkits / "certs" / ee)
    environment["TC_X509_ANCHOR_0"] = str(pkits / "certs" / "TrustAnchorRootCertificate.crt")
    for index, name in enumerate(candidates):
        environment[f"TC_X509_CANDIDATE_{index}"] = str(pkits / "certs" / name)
    for index, name in enumerate(crls):
        environment[f"TC_X509_CRL_{index}"] = str(pkits / "crls" / name)
    if ee in INDIRECT_CRL_MISSING or ee == "InvalidIDPwithindirectCRLTest26EE.crt":
        environment["TC_X509_EXPECT_CRL_ISSUER"] = "missing"
    elif ee in INDIRECT_CRL_FIXTURES and ee not in IMPLICIT_CRL_ISSUER:
        _, expected_crl = INDIRECT_CRL_FIXTURES[ee]
        environment["TC_X509_EXPECT_CRL_ISSUER"] = str(crls.index(expected_crl))
        if ee == "InvalidcRLIssuerTest27EE.crt":
            environment["TC_X509_EXPECT_DIRECT_CRL"] = "1"
    environment["TC_X509_AT"] = PKITS_VALIDATION_TIME
    environment["TC_X509_EXPECT_PATH"] = path_status
    if rev_status is not None:
        environment["TC_X509_EXPECT_REVOCATION"] = rev_status
    if flags:
        environment["TC_X509_FLAGS"] = str(flags)
    for index, policy in enumerate(policies):
        environment[f"TC_X509_POLICY_{index}"] = f"{POLICY_OID_PREFIX}{policy:02x}"
    if delta:
        environment["TC_X509_DELTA"] = "1"
    try:
        run_path_reader(reader, environment)
    except AssertionError as error:
        raise AssertionError(f"PKITS {ee} (flags={flags}, policies={policies}): {error}") from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    args = parser.parse_args()
    present = sorted(p.name for p in (args.corpus / "certs").glob("*EE.crt"))
    listed = sorted(row[0] for row in PKITS_EE_CASES)
    if present != listed:
        raise AssertionError(f"PKITS EE mismatch: {set(present) ^ set(listed)}")
    check_indirect_crl_fixtures(args.corpus)
    for ee, candidates, crls, delta, path_status, rev_status in PKITS_EE_CASES:
        run_case(args.reader, args.corpus, ee, candidates, crls, delta, path_status, rev_status)
    by_certificate = {row[0]: row for row in PKITS_EE_CASES}
    for fixture, flags, policies, path_status in POLICY_VARIANTS:
        ee = f"{fixture}EE.crt"
        _, candidates, _, _, _, _ = by_certificate[ee]
        run_case(args.reader, args.corpus, ee, candidates, (), False, path_status, None,
                 flags=flags, policies=policies)
    # Test 30 permits the indirect CRL to supply evidence for its own signer
    # only after the signer's certificate and CRL signature are validated.
    ee = "ValidcRLIssuerTest30EE.crt"
    _, (issuer, _), crls, delta, _, _ = by_certificate[ee]
    unrelated_signer, _ = INDIRECT_CRL_FIXTURES["ValidcRLIssuerTest28EE.crt"]
    for candidates in ((issuer,), (issuer, unrelated_signer)):
        run_case(args.reader, args.corpus, ee, candidates, crls, delta, "valid", "invalid")
    print(f"Checked {len(PKITS_EE_CASES)} NIST PKITS fixtures, "
          f"{len(POLICY_VARIANTS)} policy variants, and 2 CRL signer variants")


if __name__ == "__main__":
    main()
