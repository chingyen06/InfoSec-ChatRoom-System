from threading import Lock


MAX_SEQUENCE_NUMBER = (1 << 64) - 1
DEFAULT_WINDOW_SIZE = 64


class ReplayProtection:
    """
    使用 Sequence Number 與 Sliding Window
    防止已驗證的訊息被重複接受。

    每個實例只負責一個接收方向的 Session。
    """

    def __init__(
        self,
        window_size: int = DEFAULT_WINDOW_SIZE,
    ):
        if type(window_size) is not int:
            raise TypeError("window_size must be int")

        if not 1 <= window_size <= 4096:
            raise ValueError("Invalid window size")

        self._window_size = window_size
        self._highest_sequence = 0
        self._bitmap = 0
        self._mask = (1 << window_size) - 1
        self._lock = Lock()

    @property
    def highest_sequence(self) -> int:
        with self._lock:
            return self._highest_sequence

    def _validate_sequence(
        self,
        sequence_number: int,
    ) -> None:
        if type(sequence_number) is not int:
            raise TypeError("sequence_number must be int")

        if not 1 <= sequence_number <= MAX_SEQUENCE_NUMBER:
            raise ValueError("Invalid sequence number")

    def _can_accept_unlocked(
        self,
        sequence_number: int,
    ) -> bool:
        # 尚未接收的新編號
        if sequence_number > self._highest_sequence:
            return True

        offset = self._highest_sequence - sequence_number

        # 超出接收視窗
        if offset >= self._window_size:
            return False

        # 檢查是否已經接收過
        return (self._bitmap & (1 << offset)) == 0

    def can_accept(
        self,
        sequence_number: int,
    ) -> bool:
        """
        預先檢查訊息編號，不修改接收狀態。
        """
        self._validate_sequence(sequence_number)

        with self._lock:
            return self._can_accept_unlocked(
                sequence_number
            )

    def accept(
        self,
        sequence_number: int,
    ) -> bool:
        """
        接受已完成身分、簽章及完整性驗證的訊息，
        並更新接收視窗。

        True: 首次接受
        False: 重複訊息或超出視窗
        """
        self._validate_sequence(sequence_number)

        with self._lock:
            if not self._can_accept_unlocked(
                sequence_number
            ):
                return False

            if sequence_number > self._highest_sequence:
                shift = (
                    sequence_number
                    - self._highest_sequence
                )

                if shift >= self._window_size:
                    self._bitmap = 0
                else:
                    self._bitmap = (
                        self._bitmap << shift
                    ) & self._mask

                self._highest_sequence = sequence_number
                self._bitmap |= 1

            else:
                offset = (
                    self._highest_sequence
                    - sequence_number
                )

                self._bitmap |= 1 << offset

            return True


class SequenceGenerator:
    """
    為單一 Session 的發送方向產生遞增編號。
    """

    def __init__(self):
        self._sequence = 0
        self._lock = Lock()

    def next_sequence(self) -> int:
        with self._lock:
            if self._sequence >= MAX_SEQUENCE_NUMBER:
                raise OverflowError(
                    "Sequence exhausted; create a new session"
                )

            self._sequence += 1

            return self._sequence
