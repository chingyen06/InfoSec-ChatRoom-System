from app.schemas import FRAME_VERSION


def ws_frame(frame_type: str, data: dict) -> dict:
    return {"v": FRAME_VERSION, "type": frame_type, "data": data}


def error_frame(code: str, detail: str, ref: dict | None = None) -> dict:
    frame = {"v": FRAME_VERSION, "type": "error", "code": code, "detail": detail}
    return frame if ref is None else {**frame, "ref": ref}
