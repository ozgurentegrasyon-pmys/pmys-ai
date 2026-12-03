import json
import os
import tempfile
from pathlib import Path

PROFILE = Path("/app/data/pmys-model-profile.json")


def read_model_profile():
    try:
        with PROFILE.open("rb") as stream:
            raw = stream.read(8193)
    except FileNotFoundError:
        return None
    if len(raw) > 8192:
        raise ValueError("Model profili çok büyük.")
    return json.loads(raw)


def write_model_profile(profile):
    if profile is None:
        PROFILE.unlink(missing_ok=True)
    else:
        with tempfile.NamedTemporaryFile(dir=PROFILE.parent, delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(json.dumps(profile, allow_nan=False).encode())
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
                temporary.replace(PROFILE)
            finally:
                temporary.unlink(missing_ok=True)
    descriptor = os.open(PROFILE.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
