import pytest
from xfor_qsiem.cbom_interop import CBOMInteroperabilityError, export_xfor_inventory_to_cbom, import_cbom_to_xfor_inventory


def export(name="AES-256", **extra):
    return export_xfor_inventory_to_cbom([{"asset_id": "A", "algorithm": name, **extra}], component_name="X-FOR")


def test_export_shape_and_secret_omission():
    bom = export("ML-DSA-65", private_key="SECRET", password="SECRET")
    asset = bom["components"][0]
    assert bom["specVersion"] == "1.7"
    assert asset["cryptoProperties"]["assetType"] == "algorithm"
    assert asset["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    assert "SECRET" not in str(bom)


def test_round_trip():
    source = [{"asset_id":"GRID-1","algorithm":"ECDSA-P256","sector":"energy","criticality":"critical",
               "internet_exposed":False,"firmware_or_root_of_trust":True,"data_retention_years":8,
               "dependency_count":12,"evidence_status":"verified","updateability":"limited"}]
    assert import_cbom_to_xfor_inventory(export_xfor_inventory_to_cbom(source, component_name="Grid")) == source


@pytest.mark.parametrize(("name","primitive"), [
    ("AES-256","block-cipher"),("AES-256-GCM","ae"),("CHACHA20","stream-cipher"),
    ("CHACHA20-POLY1305","ae"),("SHA-256","hash"),("SHAKE256","xof"),("HMAC-SHA-256","mac"),
    ("ECDH-P256","key-agree"),("ML-KEM-768","kem"),("ML-DSA-65","signature"),("RSA-2048","pke"),
    ("VENDOR-UNKNOWN","unknown")
])
def test_primitive_map(name, primitive):
    assert export(name)["components"][0]["cryptoProperties"]["algorithmProperties"]["primitive"] == primitive


@pytest.mark.parametrize(("name","level"), [("ML-KEM-768",3),("ML-DSA-65",3),("SLH-DSA-SHA2-128S",1),("SLH-DSA-SHAKE-256F",5)])
def test_exact_nist_set(name, level):
    alg = export(name)["components"][0]["cryptoProperties"]["algorithmProperties"]
    assert alg["nistQuantumSecurityLevel"] == level and alg["parameterSetIdentifier"] == name


@pytest.mark.parametrize("name", ["ML-KEM-768-TEST","ML-DSA-65-FAKE","SLH-DSA-VENDOR-128"])
def test_no_partial_nist_inference(name):
    alg = export(name)["components"][0]["cryptoProperties"]["algorithmProperties"]
    assert "nistQuantumSecurityLevel" not in alg


def test_execution_environment_not_assumed():
    assert "executionEnvironment" not in export()["components"][0]["cryptoProperties"]["algorithmProperties"]


@pytest.mark.parametrize("bad", [True, "software", "Hardware", 1])
def test_execution_environment_enum(bad):
    with pytest.raises(CBOMInteroperabilityError): export(execution_environment=bad)


@pytest.mark.parametrize("bad", ["2026-12-18","2026-12-18T12:00:00","invalid","2026-02-30T12:00:00Z"])
def test_timestamp_validation(bad):
    with pytest.raises(CBOMInteroperabilityError):
        export_xfor_inventory_to_cbom([{"asset_id":"A","algorithm":"AES-256"}], component_name="X", timestamp=bad)


@pytest.mark.parametrize("record", [
    {"asset_id":"A","algorithm":"AES-256","sector":"outer-space"},
    {"asset_id":"A","algorithm":"AES-256","criticality":"urgent"},
    {"asset_id":"A","algorithm":"AES-256","internet_exposed":"false"},
    {"asset_id":"A","algorithm":"AES-256","data_retention_years":float("nan")},
    {"asset_id":"A","algorithm":"AES-256","dependency_count":True},
])
def test_invalid_inventory_fields(record):
    with pytest.raises(CBOMInteroperabilityError):
        export_xfor_inventory_to_cbom([record], component_name="X")


def test_duplicate_asset_ids_rejected():
    with pytest.raises(CBOMInteroperabilityError):
        export_xfor_inventory_to_cbom([{"asset_id":"A","algorithm":"AES"},{"asset_id":"A","algorithm":"RSA"}], component_name="X")


def test_skip_non_algorithm_assets_and_secret_material():
    bom = export()
    bom["components"].append({"type":"cryptographic-asset","name":"key","cryptoProperties":{
        "assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"private-key","value":"SECRET"}}})
    bom["components"].append({"type":"library","name":"openssl"})
    assert len(import_cbom_to_xfor_inventory(bom)) == 1
    assert "SECRET" not in str(import_cbom_to_xfor_inventory(bom))


@pytest.mark.parametrize("bad", [None, [], {"specVersion":"1.7"},
    {"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}])
def test_invalid_cbom_envelope(bad):
    with pytest.raises(CBOMInteroperabilityError): import_cbom_to_xfor_inventory(bad)


def test_duplicate_refs_and_properties_rejected():
    bom = export()
    bom["components"].append({"type":"library","name":"duplicate","bom-ref":bom["components"][0]["bom-ref"]})
    with pytest.raises(CBOMInteroperabilityError, match="bom-ref"): import_cbom_to_xfor_inventory(bom)
    bom = export(); bom["components"][0]["properties"].append({"name":"xfor:asset_id","value":"A"})
    with pytest.raises(CBOMInteroperabilityError, match="property"): import_cbom_to_xfor_inventory(bom)


@pytest.mark.parametrize(("key","value"), [
    ("xfor:data_retention_years","NaN"),("xfor:data_retention_years","Infinity"),
    ("xfor:data_retention_years","-1"),("xfor:dependency_count","1.5"),
    ("xfor:dependency_count","-1"),("xfor:internet_exposed","yes")
])
def test_invalid_custom_property_rejected(key,value):
    bom=export(); props=bom["components"][0]["properties"]
    props[:]=[p for p in props if p["name"] != key]; props.append({"name":key,"value":value})
    with pytest.raises(CBOMInteroperabilityError): import_cbom_to_xfor_inventory(bom)
