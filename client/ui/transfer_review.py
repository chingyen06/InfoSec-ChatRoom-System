"""Modal confirmation for the opt-in transfer worker."""

from tkinter import messagebox

from client.application.recovery_transfer import TransferReview


def confirm_transfer(parent, review):
    if type(review) is not TransferReview:
        return False
    history = "包含最近 30 天內的歷史副本" if review.history else "僅含原始密文"
    return messagebox.askyesno(
        "確認跨裝置移轉",
        f"請在兩台裝置上分別核對以下指紋。\n\n"
        f"來源 {review.source_device}\nX25519  {review.source_x}\nEd25519  {review.source_ed}\n\n"
        f"目標 {review.target_device}\nX25519  {review.target_x}\nEd25519  {review.target_ed}\n\n"
        f"備份 {review.backup_ref}（{history}）\n\n確認指紋一致並允許本次移轉？",
        parent=parent, default=messagebox.NO,
    )
