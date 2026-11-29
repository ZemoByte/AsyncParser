#!/usr/bin/env python3
"""Static single-EXE diagnostic prototype.

NOT VALIDATED. Reads one file, never executes or uploads it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
from importlib.resources import files
from pathlib import Path

import dnfile
import lightgbm as lgb
import numpy as np
import pefile
import tlsh
from scipy.sparse import csr_matrix

from Tools._common import sha256_file
from Tools.ImportTable.import_table import carve as carve_imports
from Tools.MemberRef.member_ref import carve as carve_memberref
from Tools.TypeRef.type_ref import carve as carve_typeref
from Tools.AssemblyRef.assembly_ref import carve as carve_assemblyref
from Tools.ImplMap.impl_map import carve as carve_implmap
from Tools.Structure.structure import carve as carve_structure

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parent.parent


def asset_path(name: str) -> Path:
    """Resolve a packaged model asset, with a repository fallback."""
    try:
        return Path(str(files("Tools.Models").joinpath("assets", name)))
    except (FileNotFoundError, ModuleNotFoundError, TypeError):
        return SCRIPT_DIR / "assets" / name


DEFAULT_MODEL = asset_path("capability.json")
DEFAULT_FAMILY = asset_path("family_asyncrat_xworm.json")
BANNER = ("NOT VALIDATED — dataset gate failed; research prototype; "
          "not a detector.")
FAMILY_REASON = "only AsyncRAT vs XWorm is modeled; other families are not"
FAMILY_SCOPE = ("AsyncRAT", "XWorm")
FAMILY_DISTANCE = 100


class Abstain(Exception):
    """Raised when the prototype must abstain."""


class InputError(Exception):
    """Raised when the input cannot be read or scored."""


def parse_static(data: bytes) -> None:
    """Validate one in-memory PE as a .NET assembly."""
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories()
    except Exception as exc:
        raise Abstain(f"parse_failure: {exc}") from exc
    try:
        dn = dnfile.dnPE(data=data)
    except Exception as exc:
        raise Abstain(f"parse_failure: {exc}") from exc
    finally:
        pe.close()
    if dn.net is None or dn.net.mdtables is None:
        raise Abstain("rejected_non_dotnet")


def _carved_values(result: dict | list[str], name: str) -> list[str]:
    if isinstance(result, dict):
        if not result.get("ok"):
            raise Abstain(f"{name}_parse_failure: {result.get('error')}")
        return list(result.get("values") or [])
    return list(result)


def extract(path: Path, artifact: dict,
            data: bytes | None = None) -> tuple[csr_matrix, int, dict]:
    """Extract a capability vector from one read of the input bytes."""
    if data is None:
        data = path.read_bytes()
    parse_static(data)
    typeref = _carved_values(carve_typeref(path, data), "typeref")
    memberref = _carved_values(carve_memberref(path, data), "memberref")
    values = set(typeref) | set(memberref)
    values.update(_carved_values(carve_assemblyref(path, data), "assemblyref"))
    values.update(_carved_values(carve_implmap(path, data), "implmap"))
    values.update(_carved_values(carve_imports(path, data), "importtable"))
    structure = carve_structure(path, data)
    error = structure.get("parse_error") or structure.get("pe_parse_error")
    if error:
        raise Abstain(f"structure_parse_failure: {error}")
    combined = len(typeref) + len(memberref)
    if combined < int(artifact["abstain_threshold"]):
        raise Abstain(
            f"too_few_typeref_memberref ({combined} < "
            f"{artifact['abstain_threshold']})")
    index = {name: position
             for position, name in enumerate(artifact["feature_names"])}
    columns = sorted(index[value] for value in values if value in index)
    X = csr_matrix(
        (np.ones(len(columns), dtype=np.float32),
         (np.zeros(len(columns), dtype=np.int64), columns)),
        shape=(1, int(artifact["vocab_size"])),
    )
    return X, combined, structure


def load_family_references(data_root: Path = ROOT / "Data") -> list[dict]:
    db = data_root / "DataSet.db"
    if not db.is_file():
        return []
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        families = {row[0]: ("AsyncRAT" if row[1] == "verified"
                             else (row[2] or ""))
                    for row in conn.execute(
                        "SELECT sha256, lbl_sts, sug_fam FROM dataset "
                        "WHERE lbl_sts IN ('verified','verified_other')")}
    finally:
        conn.close()
    references = []
    for path in (data_root / "Clusters").glob("*.json"):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        family = families.get(str(payload.get("sha256") or ""))
        digest = payload.get("fields", {}).get("tlsh")
        if family and digest:
            references.append({"sha256": str(payload["sha256"]),
                               "family": family, "tlsh": digest})
    return references


def nearest_reference(data: bytes,
                      references: list[dict]) -> dict | None:
    if not references:
        return None
    try:
        target = tlsh.hash(data)
    except Exception:
        return None
    best = None
    for reference in references:
        try:
            distance = tlsh.diff(target, reference["tlsh"])
        except Exception:
            continue
        if best is None or distance < best["distance"]:
            best = {"sha256": reference["sha256"],
                    "family": reference["family"], "distance": distance}
    return best


def family_eligible(reference: dict | None) -> bool:
    return (reference is not None
            and reference.get("family") in FAMILY_SCOPE
            and reference.get("distance") is not None
            and reference["distance"] <= FAMILY_DISTANCE)


class NativeModel:
    def __init__(self, booster: "lgb.Booster"):
        self.booster = booster

    def predict_proba(self, X):
        probability = np.asarray(self.booster.predict(X), dtype=float)
        return np.column_stack([1.0 - probability, probability])


def _number(value, name: str, low: float = 0.0,
            high: float = 1.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InputError(f"invalid {name}")
    number = float(value)
    if not np.isfinite(number) or not low <= number <= high:
        raise InputError(f"invalid {name}")
    return number


def load_artifact(path: Path) -> dict:
    """Load and validate a native LightGBM manifest and its local text model."""
    if path.suffix == ".joblib":
        raise InputError("joblib inference is disabled; use the native .json manifest")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise InputError(f"cannot load native model {path}: {exc}") from exc
    if not isinstance(manifest, dict):
        raise InputError(f"invalid native manifest: {path}")
    required = ("model_file", "vocab_size", "feature_names")
    if any(key not in manifest for key in required):
        raise InputError(f"invalid native manifest: missing required keys")
    model_file = manifest["model_file"]
    if not isinstance(model_file, str) or not model_file:
        raise InputError("invalid model_file")
    relative = Path(model_file)
    if relative.is_absolute() or ".." in relative.parts:
        raise InputError("model_file escapes the model directory")
    model_path = (path.parent / relative).resolve()
    if model_path.parent != path.parent.resolve():
        raise InputError("model_file escapes the model directory")
    vocab_size = manifest["vocab_size"]
    if isinstance(vocab_size, bool) or not isinstance(vocab_size, int) \
            or vocab_size <= 0:
        raise InputError("invalid vocab_size")
    names = manifest["feature_names"]
    if not isinstance(names, list) or len(names) != vocab_size \
            or not all(isinstance(name, str) for name in names):
        raise InputError("feature_names length does not match vocab_size")
    try:
        booster = lgb.Booster(model_file=str(model_path))
    except (OSError, TypeError, ValueError, lgb.basic.LightGBMError) as exc:
        raise InputError(f"cannot load native model {path}: {exc}") from exc
    if booster.num_feature() != vocab_size:
        raise InputError("booster feature count does not match vocab_size")
    if "abstain_threshold" in manifest:
        value = manifest["abstain_threshold"]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise InputError("invalid abstain_threshold")
    if "classes" in manifest:
        classes = manifest["classes"]
        if not isinstance(classes, list) or len(classes) != 2 \
                or not all(isinstance(name, str) for name in classes):
            raise InputError("invalid family classes")
    else:
        exact = _number(manifest.get("threshold_exact",
                                     manifest.get("threshold")),
                        "threshold_exact")
        display = _number(manifest.get("threshold", exact), "threshold")
        manifest["threshold_exact"] = exact
        manifest["threshold"] = display
    return {**manifest, "model": NativeModel(booster)}


def family_stage(artifact: dict, X: csr_matrix) -> dict:
    model = artifact["model"]
    probabilities = np.asarray(model.predict_proba(X)[0], dtype=float)
    classes = list(artifact.get("classes") or [])
    if len(classes) != len(probabilities):
        raise InputError("family class count does not match model output")
    by_name = {name: float(probabilities[index])
               for index, name in enumerate(classes)}
    predicted = classes[int(np.argmax(probabilities))]
    return {"status": "scored", "AsyncRAT": by_name.get("AsyncRAT"),
            "XWorm": by_name.get("XWorm"), "predicted": predicted,
            "note": "diagnostic, n=29"}


def evaluate(path: Path, artifact: dict, family_artifact: dict | None,
             references: list[dict] | None = None) -> dict:
    try:
        data = path.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
    except OSError as exc:
        raise InputError(f"read/hash failed: {exc}") from exc
    result = {"validated": False, "gate": "FAIL", "sha256": sha,
              "stage1": {"status": "abstain"}, "stage2": {"status": "abstain"},
              "abstain": None}
    try:
        X, combined, _structure = extract(path, artifact, data)
    except Abstain as exc:
        result["stage1"] = {"status": "abstain", "reason": str(exc)}
        result["stage2"] = {"status": "abstain", "reason": "stage 1 abstained"}
        result["abstain"] = str(exc)
        result["references"] = None
        return result
    score = float(artifact["model"].predict_proba(X)[0, 1])
    threshold = float(artifact["threshold_exact"])
    predicted = "RAT" if score >= threshold else "benign"
    result["stage1"] = {
        "status": "scored", "score": score, "threshold": threshold,
        "threshold_display": float(artifact["threshold"]),
        "predicted": predicted,
    }
    result["references"] = {"typeref_memberref": combined,
                            "abstain_threshold": artifact["abstain_threshold"]}
    reference = nearest_reference(data, references or [])
    if reference:
        result["family_scope"] = {
            "nearest_family": reference["family"],
            "nearest_sha8": reference["sha256"][:8],
            "distance": reference["distance"],
        }
    if predicted != "RAT":
        result["stage2"] = {"status": "abstain", "reason": FAMILY_REASON}
    elif family_artifact is None:
        result["stage2"] = {"status": "abstain",
                            "reason": "family artifact not found"}
    elif not family_eligible(reference):
        result["stage2"] = {
            "status": "abstain",
            "reason": ("nearest known family is outside AsyncRAT/XWorm; "
                       "other families are not modeled"),
        }
    else:
        result["stage2"] = family_stage(family_artifact, X)
    return result


def render_text(result: dict) -> str:
    lines = [BANNER]
    stage1 = result["stage1"]
    if stage1["status"] == "scored":
        lines.append(f"stage1: score={stage1['score']:.6f} "
                     f"threshold={stage1['threshold_display']:.3f} "
                     f"predicted={stage1['predicted']}")
    else:
        lines.append(f"stage1: abstain ({stage1['reason']})")
    stage2 = result["stage2"]
    if stage2["status"] == "scored":
        lines.append(f"stage2: AsyncRAT={stage2['AsyncRAT']:.6f} "
                     f"XWorm={stage2['XWorm']:.6f} "
                     f"predicted={stage2['predicted']} "
                     f"({stage2['note']})")
    else:
        lines.append(f"family abstain: {stage2['reason']}")
    if result.get("abstain"):
        lines.append(f"abstain: {result['abstain']}")
    return "\n".join(lines)


def _error_payload(exc: Exception) -> dict:
    return {"banner": BANNER, "validated": False, "gate": "FAIL",
            "sha256": None, "stage1": {"status": "error"},
            "stage2": {"status": "error"}, "abstain": None,
            "error": str(exc)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Static diagnostic prototype")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", type=Path)
    group.add_argument("--dir", type=Path)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--family-model", type=Path, default=DEFAULT_FAMILY)
    args = parser.parse_args()
    try:
        artifact = load_artifact(args.model)
        family = (load_artifact(args.family_model)
                  if args.family_model.is_file() else None)
        references = load_family_references()
        if args.dir is not None:
            files_to_scan = sorted(
                path for path in args.dir.iterdir()
                if path.is_file() and path.suffix.lower() == ".exe")
            if not files_to_scan:
                raise InputError(f"no .exe files found in {args.dir}")
            results = [evaluate(path, artifact, family, references)
                       for path in files_to_scan]
            if args.json:
                print(json.dumps({"banner": BANNER, "gate": "FAIL",
                                  "results": results}, indent=2))
            else:
                print(BANNER)
                print("sha8      decision  score      abstain")
                for result in results:
                    sha8 = result["sha256"][:8]
                    if result["stage1"]["status"] == "scored":
                        print(f"{sha8}  {result['stage1']['predicted']:<8}  "
                              f"{result['stage1']['score']:.6f}  -")
                    else:
                        print(f"{sha8}  abstain   -          "
                              f"{result['abstain']}")
            abstained = sum(result["stage1"]["status"] == "abstain"
                            for result in results)
            return 2 if abstained == len(results) else 0
        result = evaluate(args.file, artifact, family, references)
    except (InputError, OSError) as exc:
        payload = _error_payload(exc)
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(BANNER)
            print(f"error: {exc}")
        return 1
    payload = {"banner": BANNER, **result}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(render_text(result))
    return 0 if result["stage1"]["status"] == "scored" else 2


def cli() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    raise SystemExit(main())
