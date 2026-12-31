"""Modal confirmation for the opt-in transfer worker."""

from datetime import datetime, timezone
from tkinter import messagebox

from client.application.recovery_transfer import TransferReview


def omitted_text(count):
    return f"\n{count} 則歷史副本已到期、金鑰已失效，或你已撤銷對方的信任，只保留密文。" if count else ""


def confirm_transfer(parent, review):
    if type(review) is not TransferReview:
        return False
    history = "包含歷史副本，仍受原始 30 天保存期限與金鑰有效性限制" if review.history else "僅含原始密文信封"
    return messagebox.askyesno(
        "確認跨裝置移轉",
        f"請在兩台裝置上分別核對以下指紋。\n\n"
        f"來源 {review.source_device}\nX25519  {review.source_x}\nEd25519  {review.source_ed}\n\n"
        f"目標 {review.target_device}\nX25519  {review.target_x}\nEd25519  {review.target_ed}\n\n"
        f"備份 {review.backup_ref}（{history}）\n快照 {review.backup_id}\n"
        f"SHA-256  {review.backup_digest}\n備份金鑰 ID  {review.backup_key}\n"
        f"歷史金鑰 ID  {', '.join(review.archive_keys) or '無'}\n"
        f"有效至 {datetime.fromtimestamp(review.expires, timezone.utc).isoformat()}\n\n確認指紋一致並允許本次移轉？",
        parent=parent, default=messagebox.NO,
    )
