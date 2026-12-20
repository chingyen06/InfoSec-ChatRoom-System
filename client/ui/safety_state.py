"""Fixed security messages shared by controls and safe exception presentation."""

from client.application.safety import SafetyState

LABELS = {
    SafetyState.LOCKED: "本機金鑰已鎖定；請開啟裝置金鑰並解鎖。",
    SafetyState.NOT_CREATED: "尚無本機金鑰；可明確首次建立，不能連線聊天。",
    SafetyState.MISSING: "原金鑰遺失或不一致；禁止續用與補建，請確認原資料。",
    SafetyState.CORRUPT: "金鑰資料無法驗證；已停止通訊，不會重建。",
    SafetyState.UNLOCK_FAILED: "金鑰無法解鎖；請重新輸入獨立密語，不會建立替代金鑰。",
    SafetyState.NOT_INITIALIZED: "金鑰已解鎖；請核對並初始化原裝置後連線。",
    SafetyState.REVOKED: "本機金鑰已永久撤銷；禁止初始化、連線及重送。",
    SafetyState.REVOCATION_PENDING: "本機禁止通訊已保存；請到撤銷視窗完成待辦，不能續用。",
    SafetyState.DEVICE_UNAVAILABLE: "裝置回報不可用；尚未確認本機永久撤銷，請核對原裝置與伺服器。",
    SafetyState.IDENTITY_MISMATCH: "原裝置與公鑰不一致；請重新查核，不能建立會話。",
    SafetyState.AUTH_FAILED: "裝置認證失敗；請確認原身分及伺服器設定，再按「重新查核」。",
    SafetyState.AUTH_TIMEOUT: "裝置認證逾時；連線已停止，請確認後按「重新查核」。",
    SafetyState.CLOSE_FAILED: "舊安全資源清理失敗；請按「重試清理」，不能啟動替代連線。",
    SafetyState.STORAGE_FAILED: "本機安全資料無法讀寫；已停止通訊，請修復後重新查核。",
    SafetyState.READY: "本機裝置已就緒；可啟動連線並確認對方信任。",
    SafetyState.STARTING: "正在驗證裝置並建立連線；尚未開放聊天。",
    SafetyState.CONNECTED: "裝置認證完成；僅可使用已信任裝置的有效會話。",
}
