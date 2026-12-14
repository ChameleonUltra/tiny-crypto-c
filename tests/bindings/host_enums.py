# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare host selectors by member name, including implicit C# increments."""
from enum import IntEnum, IntFlag
import re

from bindings.generate_rust_ffi import enum_items, enum_members
from null_guard import generate


def dotnet_enums(source):
    source = re.sub(r"//[^\n]*", "", source)
    enums = {}
    constants = {}
    for group, body in re.findall(r"class (NativeConstants|HostConstants)\s*{([^}]*)}", source):
        for key, value in re.findall(r"public const int (\w+) = (\d+);", body):
            constants[group + "." + key] = int(value)
    for name, body in re.findall(r"(?:public|internal)\s+enum\s+(\w+)\s*:\s*(?:uint|byte|ushort)\s*{([^}]*)}", source):
        entries = {}
        value = -1
        for item in body.strip().rstrip(",").split(","):
            member, explicit, literal = item.strip().partition("=")
            if not member.strip().isidentifier():
                raise ValueError(f"Unsupported {name} member: {item}")
            literal = literal.strip()
            if explicit:
                value = constants[literal] if literal in constants else int(literal, 0)
            else:
                value += 1
            entries[member.strip()] = value
        enums[name] = entries
    return enums


def normalized(name):
    return name.replace("_", "").lower()


def check_values(test, bindings):
    import _tiny_crypto_session as session
    import tiny_crypto as crypto
    import tiny_crypto_osdp as osdp
    import tiny_crypto_scp11 as scp11
    import tiny_crypto_scp_tdea as tdea

    managed = dotnet_enums("\n".join(p.read_text() for p in (bindings / "dotnet").glob("*.cs")))
    selectors = {cls for module in (crypto, osdp, scp11, tdea, session) for cls in vars(module).values()
                 if isinstance(cls, type) and issubclass(cls, (IntEnum, IntFlag)) and cls.__module__ == module.__name__}
    ast = generate.translation_unit("clang", "#include <tiny_crypto/ffi.h>\n"
                                    "enum { TC_FFI_EXPECTED_ABI = TC_FFI_ABI_VERSION };\n")
    groups = {}
    for node in ast["inner"]:
        if node["kind"] != "EnumDecl" or not node.get("inner"):
            continue
        members = enum_members(node)
        if members and members[0]["name"].startswith("TC_FFI_"):
            group = {key.removeprefix("TC_FFI_"): value for key, _, value in enum_items(node)}
            groups[next(iter(group))] = group

    # Certificate and card readers share native selectors with the host ABI.
    piv = generate.translation_unit("clang", "#include <tiny_crypto/x509.h>\n"
                                    "#include <tiny_crypto/piv_key_proof.h>\n"
                                    "#include <tiny_crypto/x509_ocsp.h>\n"
                                    "#include <tiny_crypto/piv_cvc.h>\n"
                                    "#include <tiny_crypto/piv_oid.h>\n"
                                    "#include <tiny_crypto/piv_certificate.h>\n"
                                    "#include <tiny_crypto/piv_catalog.h>\n"
                                    "#include <tiny_crypto/piv_discovery.h>\n"
                                    "#include <tiny_crypto/piv_vci.h>\n"
                                    "#include <tiny_crypto/piv_cbeff.h>\n"
                                    "#include <tiny_crypto/piv_cms.h>\n"
                                    "#include <tiny_crypto/piv_card_check.h>\n"
                                    "#include <tiny_crypto/eac_cvc.h>\n"
                                    "#include <tiny_crypto/scp.h>\n"
                                    "enum { CHECK_PIV_PIN = TC_PIV_POLICY_PIV_PIN, "
                                    "CHECK_GLOBAL_PIN = TC_PIV_POLICY_GLOBAL_PIN, "
                                    "CHECK_OCC = TC_PIV_POLICY_OCC, CHECK_VCI = TC_PIV_POLICY_VCI, "
                                    "CHECK_VCI_WITHOUT_PAIRING = TC_PIV_POLICY_VCI_WITHOUT_PAIRING };\n",
                                    definitions=generate.feature_definitions())
    for node in piv["inner"]:
        if node["kind"] != "EnumDecl" or not node.get("inner"):
            continue
        members = enum_members(node)
        if members and members[0]["name"] in {
                "TC_PIV_RSA_PKCS1_V15", "TC_PIV_KEY_PIV_AUTHENTICATION",
                "TC_TWIC_NEXGEN_PROOF_TWIC_APPLICATION", "TC_TWIC_NEXGEN_PROOF_ECDSA_P384",
                "TC_SIGNATURE_ECDSA", "TC_X509_CRL_COMPLETE_ONLY",
                "TC_X509_OCSP_SUCCESSFUL", "TC_PIV_OIDS_ONLY", "TC_PIV_OID_UNKNOWN",
                "TC_PIV_CERTIFICATE_SLOT", "TC_PIV_CERTIFICATE_PLAIN",
                "TC_EAC_RSA_V15", "TC_EAC_TERMINAL", "TC_EAC_IS",
                "TC_SCP11_AID_LEGACY_INSTALL", "TC_SCP11_MEMORY_VOLATILE", "TC_SCP11_STORE_DATA_DGI",
                "TC_SCP_ROLE_HOST",
                "TC_SCP11_SUPPORT_A", "TC_SCP11_PERSISTENT_OCE_KEY",
                "TC_SCP11_CERTIFICATE_GP", "TC_SCP11_GP_KEY_AGREEMENT",
                "TC_PIV_CBEFF_FORMAT_UNKNOWN", "CHECK_PIV_PIN", "TC_PIV_DISCOVERY_PIV", "TC_PIV_PREFERENCE_NONE",
                "TC_PIV_REFERENCE_GLOBAL", "TC_PIV_CVC_CARD_APPLICATION", "TC_PIV_APPLICATION_NONE", "TC_PIV_KIND_CCC",
                "TC_PIV_OBJECT_PRESENT", "TC_PIV_CARD_PROVE_DIGITAL_SIGNATURE", "TC_PIV_VCI_PAIRED",
                "TC_PIV_CHECK_MANDATORY_OBJECT", "TC_PIV_CHECK_PASSED", "TC_PIV_REASON_NONE",
                "TC_PIV_COMMAND_SELECT", "TC_PIV_SW_SUCCESS", "TC_PIV_CMS_CHUID",
                "TC_PIV_ACCESS_ALWAYS", "TC_PIV_MANDATORY", "TC_KEY_USAGE_DIGITAL_SIGNATURE"}:
            group = {name.removeprefix("TC_"): value for name, _, value in enum_items(node)}
            groups[next(iter(group))] = group

    # Anonymous C enums are identified by the first constant in the group.
    # Keep differences in public spelling here. Values always come from Clang.
    def compare(python, dotnet, first, prefix="", aliases=None, omit=(), managed_names=None):
        aliases = aliases or {}
        managed_names = managed_names or {}
        members = {k.removeprefix(prefix): v for group in first.split()
                   for k, v in groups[group].items() if k not in omit}
        expected = {normalized(aliases.get(k, k)): v for k, v in members.items()}
        with test.subTest(client="Python", selector=python.__name__):
            selectors.remove(python)
            test.assertEqual({normalized(k): v.value for k, v in python.__members__.items()}, expected)
        with test.subTest(client=".NET", selector=dotnet):
            test.assertEqual({normalized(managed_names.get(k, k)): v
                              for k, v in managed.pop(dotnet).items()}, expected)

    # Status is an int32_t result, separate from unsigned selector parameters.
    status_source = (bindings / "dotnet/FfiStatus.cs").read_text()
    managed["FfiStatus"] = {key: int(value) for key, value in
                            re.findall(r"internal const int (\w+) = (\d+);", status_source)}
    compare(crypto.DrbgMechanism, "DrbgMechanism", "DRBG_HASH", "DRBG_")
    compare(crypto.Status, "FfiStatus", "OK")
    version = groups["EXPECTED_ABI"]["EXPECTED_ABI"]
    test.assertEqual(session.ABI_VERSION, version)
    channel = (bindings / "dotnet/SecureChannel.cs").read_text()
    test.assertEqual(int(re.search(r"const uint AbiVersion = (\d+);", channel).group(1)), version)

    compare(crypto.ApduFormat, "ApduFormat", "APDU_SHORT", "APDU_")
    compare(crypto.ApduKind, "ApduKind", "APDU_STANDARD", "APDU_")
    compare(crypto.ApduStatusClass, "ApduStatusClass", "APDU_SW_SUCCESS", "APDU_SW_")
    compare(crypto.PivRsaPadding, "PivRsaPadding", "PIV_RSA_PKCS1_V15", "PIV_RSA_")
    compare(crypto.PivProofKey, "PivProofKey", "PIV_KEY_PIV_AUTHENTICATION", "PIV_KEY_")
    compare(crypto.NexgenProofRoute, "NexgenProofRoute", "TWIC_NEXGEN_PROOF_TWIC_APPLICATION",
            "TWIC_NEXGEN_PROOF_")
    compare(crypto.NexgenProofAlgorithm, "NexgenProofAlgorithm", "TWIC_NEXGEN_PROOF_ECDSA_P384",
            "TWIC_NEXGEN_PROOF_")
    compare(crypto.ChallengeScheme, "ChallengeScheme", "SIGNATURE_ECDSA", "SIGNATURE_")
    compare(crypto.DeltaPolicy, "DeltaPolicy", "X509_CRL_COMPLETE_ONLY", "X509_CRL_",
            aliases={"DELTA_IF_AVAILABLE": "IF_AVAILABLE", "DELTA_REQUIRED": "REQUIRED"})
    compare(crypto.X509OcspResponseCode, "X509OcspResponseCode", "X509_OCSP_SUCCESSFUL", "X509_OCSP_")
    compare(crypto.X509GeneralNameType, "X509GeneralNameType", "X509_NAME_OTHER_NAME",
            "X509_NAME_", managed_names={"UniformResourceIdentifier": "Uri"})
    compare(crypto._X509Match, "X509Match", "X509_MATCH_EQUAL", "X509_MATCH_")
    compare(crypto._X509List, "X509List", "X509_LIST_RDNS", "X509_LIST_")
    compare(crypto.RsaOperation, "RsaOperation", "RSA_VALIDATE", "RSA_")
    compare(crypto._DerOperation, "DerOperation", "DER_INTEGER", "DER_")
    compare(crypto.PivSmSuite, "PivSmSuite", "PIV_SM_CS2", "PIV_SM_")
    compare(crypto.PivSmState, "PivSmState", "PIV_SM_IDLE", "PIV_SM_")
    compare(crypto.PivOidProfile, "PivOidProfile", "PIV_OIDS_ONLY", "PIV_OIDS_")
    compare(crypto.PivOid, "PivOid", "PIV_OID_UNKNOWN", "PIV_OID_")
    compare(crypto.PivCertificateProfile, "PivCertificateProfile", "PIV_CERTIFICATE_SLOT", "PIV_CERTIFICATE_")
    compare(crypto.PivCertificateCompression, "PivCertificateCompression", "PIV_CERTIFICATE_PLAIN", "PIV_CERTIFICATE_")
    compare(crypto.PivCvcRole, "PivCvcRole", "PIV_CVC_CARD_APPLICATION", "PIV_CVC_")
    compare(crypto.CardProfile, "CardProfile", "CARD_PIV", "CARD_")
    compare(crypto.CardKey, "CardKey", "CARD_KEY_PIV_AUTHENTICATION", "CARD_KEY_")
    compare(crypto.ValidationCompatibility, "ValidationCompatibility", "COMPAT_STRICT", "COMPAT_")
    compare(crypto.Revocation, "RevocationPolicy", "REVOCATION_REQUIRED", "REVOCATION_")
    compare(crypto.An10922Algorithm, "An10922Algorithm", "AN10922_AES128", "AN10922_")
    compare(crypto.Digest, "DigestAlgorithm", "SHA1")
    compare(crypto.Blake2Algorithm, "Blake2Algorithm", "BLAKE2B")
    compare(crypto.EcPointOperation, "EcPointOperation", "EC_POINT_ADD", "EC_",
            aliases={"POINT_ADD": "ADD", "POINT_MULTIPLY": "MULTIPLY"})
    compare(crypto.Curve, "EcCurve", "P192 P521")
    compare(crypto.TlvTagClass, "TlvTagClass", "TLV_CLASS_UNIVERSAL", "TLV_CLASS_")
    compare(crypto.TlvEventKind, "TlvEventKind", "TLV_BEGIN", "TLV_")
    groups["KEY_USAGE_DIGITAL_SIGNATURE"]["KEY_USAGE_NONE"] = 0
    compare(crypto.CertificateKeyUsage, "CertificateKeyUsage", "KEY_USAGE_DIGITAL_SIGNATURE",
            "KEY_USAGE_", managed_names={"CertificateSign": "CertSign"})
    compare(crypto.EacAlgorithm, "EacAlgorithm", "EAC_RSA_V15", "EAC_")
    compare(crypto.EacRole, "EacRole", "EAC_TERMINAL", "EAC_")
    compare(crypto.EacTerminalType, "EacTerminalType", "EAC_IS", "EAC_")
    compare(crypto.PivCbeffFormat, "PivCbeffFormat", "PIV_CBEFF_FORMAT_UNKNOWN", "PIV_CBEFF_",
            aliases={"FORMAT_UNKNOWN": "Unknown"})
    compare(crypto.PivObjectProfile, "PivObjectProfile", "PIV_DISCOVERY_PIV", "PIV_DISCOVERY_")
    compare(crypto.PivVciMode, "PivVciMode", "PIV_VCI_PAIRED", "PIV_VCI_")
    compare(crypto.PivPinPolicy, "PivPinPolicy", "CHECK_PIV_PIN", "CHECK_")
    compare(crypto.PivPinPreference, "PivPinPreference", "PIV_PREFERENCE_NONE", "PIV_PREFERENCE_",
            aliases={"PIV_PIN": "PIV", "GLOBAL_PIN": "GLOBAL"})
    compare(crypto.PivPinReference, "PivPinReference", "PIV_REFERENCE_GLOBAL", "PIV_REFERENCE_")
    compare(crypto.PivApplication, "PivApplication", "PIV_APPLICATION_NONE", "PIV_APPLICATION_")
    compare(crypto.PivObjectState, "PivObjectState", "PIV_OBJECT_PRESENT", "PIV_OBJECT_")
    compare(crypto.PivProofKeys, "PivProofKeys", "PIV_CARD_PROVE_DIGITAL_SIGNATURE", "PIV_CARD_PROVE_")
    compare(crypto.PivCheckKind, "PivCheckKind", "PIV_CHECK_MANDATORY_OBJECT", "PIV_CHECK_")
    compare(crypto.PivCheckOutcome, "PivCheckOutcome", "PIV_CHECK_PASSED", "PIV_CHECK_")
    compare(crypto.PivCheckReason, "PivCheckReason", "PIV_REASON_NONE", "PIV_REASON_")
    compare(crypto.PivCommand, "PivCommand", "PIV_COMMAND_SELECT", "PIV_COMMAND_")
    compare(crypto.PivStatus, "PivStatus", "PIV_SW_SUCCESS", "PIV_SW_")
    compare(crypto.PivObjectKind, "PivObjectKind", "PIV_KIND_CCC", "PIV_KIND_")
    compare(crypto.PivAccess, "PivAccess", "PIV_ACCESS_ALWAYS", "PIV_ACCESS_")
    compare(crypto.PivRequirement, "PivRequirement", "PIV_MANDATORY", "PIV_")
    compare(crypto.TlvProfile, "TlvProfile", "TLV_DER", "TLV_")
    compare(crypto.PivCmsKind, "PivCmsKind", "PIV_CMS_CHUID", "PIV_CMS_")
    compare(crypto.CmsAttributeEncoding, "CmsAttributeEncoding", "CMS_ATTRIBUTES_DER", "CMS_ATTRIBUTES_")
    compare(crypto.CmsInput, "CmsInput", "CMS_INPUT_RAW", "CMS_INPUT_")
    compare(crypto.CmsAttributeOids, "CmsAttributeOids", "CMS_OIDS_CMS", "CMS_OIDS_")
    compare(crypto.CmsOtherAttributes, "CmsOtherAttributes", "CMS_OTHER_SKIP_LISTED", "CMS_OTHER_")
    compare(crypto.ChuidProfile, "ChuidProfile", "CHUID_PIV", "CHUID_",
            omit=("CHUID_LAYOUT_ENTRIES",))
    sizes = groups["FASCN_BYTES"]
    test.assertEqual(crypto.FASCN_BYTES, sizes["FASCN_BYTES"])
    test.assertEqual(len(crypto.Fascn._fields), sizes["FASCN_FIELDS"])
    test.assertEqual(crypto._CHUID_LAYOUT_ENTRIES, groups["CHUID_PIV"]["CHUID_LAYOUT_ENTRIES"])
    lds = groups["LDS_LAYOUT"]
    test.assertEqual(crypto._LDS_LAYOUT_ENTRIES, lds["LDS_LAYOUT"])
    test.assertEqual(crypto.LDS_MAX_PARTS, lds["LDS_MAX_PARTS"])
    def managed_sizes(filename):
        source = (bindings / "dotnet" / filename).read_text()
        return {key: int(value) for key, value in
                re.findall(r"const int (\w+) = (\d+);", source)}

    kdf_limit = groups["KDF_MAX_PARTS"]["KDF_MAX_PARTS"]
    test.assertEqual(crypto.KDF_MAX_PARTS, kdf_limit)
    test.assertEqual(managed_sizes("Constants.cs")["KdfMaxParts"], kdf_limit)
    gzip = groups["GZIP_CODE_BITS"]
    test.assertEqual({key: getattr(crypto, key) for key in gzip}, gzip)
    test.assertEqual({normalized(key.removeprefix("GZIP_")): value for key, value in gzip.items()},
                     {normalized(key): value for key, value in managed_sizes("Gzip.cs").items()})
    bounds = groups["VALIDATION_MAX_ANCHORS"]
    validation = managed_sizes("Validation.cs")
    for field in ("Anchors", "Candidates", "Crls", "Parts"):
        key = "VALIDATION_MAX_" + field.upper()
        test.assertEqual(getattr(crypto, key), bounds[key])
        test.assertEqual(validation["Max" + field], bounds[key])

    width = groups["DER_LAYOUT_ENTRIES"]["DER_LAYOUT_ENTRIES"]
    test.assertEqual(crypto._DER_LAYOUT_ENTRIES, width)
    test.assertEqual(managed_sizes("Der.cs")["LayoutEntries"], width)
    constants = managed_sizes("LdsSecurityObject.cs")
    test.assertEqual(constants["LayoutEntries"], lds["LDS_LAYOUT"])
    test.assertEqual(constants["MaxParts"], lds["LDS_MAX_PARTS"])
    cms = groups["CMS_SIGNED_DATA_ENTRIES"]
    constants = managed_sizes("Cms.cs")
    test.assertEqual(crypto._CMS_SIGNED_DATA_ENTRIES, cms["CMS_SIGNED_DATA_ENTRIES"])
    test.assertEqual(crypto._CMS_SIGNER_ENTRIES, cms["CMS_SIGNER_ENTRIES"])
    test.assertEqual(constants["SignedDataEntries"], cms["CMS_SIGNED_DATA_ENTRIES"])
    test.assertEqual(constants["SignerEntries"], cms["CMS_SIGNER_ENTRIES"])
    attributes = groups["CMS_ATTRIBUTE_ENTRIES"]
    test.assertEqual(crypto._CMS_ATTRIBUTE_ENTRIES, attributes["CMS_ATTRIBUTE_ENTRIES"])
    test.assertEqual(crypto._CMS_MAX_DIGEST, attributes["CMS_MAX_DIGEST"])
    test.assertEqual(constants["AttributeEntries"], attributes["CMS_ATTRIBUTE_ENTRIES"])
    test.assertEqual(constants["MaxDigest"], attributes["CMS_MAX_DIGEST"])
    compare(crypto.TwicTpkEncoding, "TwicKeyEncoding", "TWIC_TPK_CARD", "TWIC_TPK_",
            omit=("TWIC_TPK_BYTES",))
    tpk_size = groups["TWIC_TPK_CARD"]["TWIC_TPK_BYTES"]
    test.assertEqual(crypto.TWIC_TPK_BYTES, tpk_size)
    test.assertEqual(managed_sizes("TwicPrivacy.cs")["KeySize"], tpk_size)
    test.assertEqual(crypto.TWIC_UUID_BYTES, sizes["TWIC_UUID_BYTES"])
    test.assertEqual(managed_sizes("TwicUuid.cs")["EncodedSize"], sizes["TWIC_UUID_BYTES"])
    constants = managed_sizes("Identity.cs")
    test.assertEqual(constants["EncodedSize"], sizes["FASCN_BYTES"])
    test.assertEqual(constants["FieldCount"], sizes["FASCN_FIELDS"])
    test.assertEqual(constants["LayoutEntries"], groups["CHUID_PIV"]["CHUID_LAYOUT_ENTRIES"])
    compare(crypto.KeyWrap, "KeyWrapMode", "AES_KW", "AES_")
    compare(crypto.HkdfOperation, "HkdfOperation", "HKDF_EXTRACT", "HKDF_")
    compare(crypto.Aead, "AeadMode", "AES_GCM", "AES_")
    compare(crypto.StreamCipherAlgorithm, "StreamCipherAlgorithm", "CHACHA20")
    compare(crypto.CipherMode, "BlockCipherMode", "AES_ECB")
    compare(crypto.CipherDirection, "CipherDirection", "ENCRYPT")
    compare(crypto.KbkdfMode, "KbkdfMode", "KBKDF_COUNTER", "KBKDF_")
    compare(crypto.CounterLocation, "KbkdfCounterLocation", "KBKDF_NONE", "KBKDF_",
            aliases={"BEFORE_ITER": "BEFORE_ITERATION", "AFTER_ITER": "AFTER_ITERATION"},
            managed_names={"AfterFixedInput": "AFTER_FIXED"})
    compare(crypto.Iso9797Algorithm, "Iso9797Algorithm", "ISO9797_ALG1", "ISO9797_",
            managed_names={"Algorithm1": "ALG1", "Algorithm3": "ALG3",
                           "Algorithm3ThreeKeyExtension": "ALG3_3KEY_EXTENSION"})
    compare(crypto.Iso9797Padding, "Iso9797Padding", "ISO9797_PAD_NONE", "ISO9797_",
            aliases={"PAD_NONE": "NONE"}, managed_names={"Method1": "PAD1", "Method2": "PAD2"})
    compare(crypto.Mac, "MacAlgorithm", "HMAC_SHA1")
    compare(crypto.MacOperation, "MacOperation", "MAC_GENERATE", "MAC_")
    compare(tdea.Protocol, "ScpTdeaProtocol", "SCP01")
    compare(session.Proof, "ScpProof", "SCP_HOST", "SCP_")
    compare(scp11.Curve, "Scp11Curve", "P192 P521", omit=("P192",))
    compare(scp11.Role, "ScpRole", "SCP_ROLE_HOST", "SCP_ROLE_")
    compare(scp11.Variant, "Scp11Variant", "SCP11_A", "SCP11_")
    compare(scp11.SupportedVariant, "Scp11SupportedVariant", "SCP11_SUPPORT_A", "SCP11_SUPPORT_")
    compare(scp11.Capability, "Scp11Capability", "SCP11_PERSISTENT_OCE_KEY", "SCP11_")
    compare(scp11.CertificateFormat, "Scp11CertificateFormat", "SCP11_CERTIFICATE_GP", "SCP11_CERTIFICATE_")
    compare(scp11.GpUsage, "Scp11GpUsage", "SCP11_GP_KEY_AGREEMENT", "SCP11_GP_")
    compare(scp11.AidRule, "Scp11AidRule", "SCP11_AID_LEGACY_INSTALL", "SCP11_AID_")
    compare(scp11.MemoryKind, "Scp11MemoryKind", "SCP11_MEMORY_VOLATILE", "SCP11_MEMORY_")
    compare(scp11.StoreDataFormat, "Scp11StoreDataFormat", "SCP11_STORE_DATA_DGI", "SCP11_STORE_DATA_")
    compare(osdp.KeySource, "OsdpKeySource", "OSDP_SC_PROVISIONED", "OSDP_SC_")
    # Python uses separate methods for these operations. Widths are bit counts.
    operations = {}
    for name, value in groups["SCP_COMMAND_PROTECT"].items():
        _, message, action = name.split("_")
        operations[action.title() + message.title()] = value
    test.assertEqual(managed.pop("SecureMessageOperation"), operations)
    for name, value in managed.pop("KbkdfCounterWidth").items():
        test.assertEqual(name, f"Bits{value}" if value else "None")
    test.assertFalse(managed)
    test.assertFalse(selectors)
