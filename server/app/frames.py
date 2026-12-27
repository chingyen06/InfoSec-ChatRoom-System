from app.schemas import FRAME_VERSION


def ws_frame(frame_type: str, data: dict) -> dict:
    return {"v": FRAME_VERSION, "type": frame_type, "data": data}


def error_frame(code: str, detail: str) -> dict:
    return {"v": FRAME_VERSION, "type": "error", "code": code, "detail": detail}
