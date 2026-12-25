import unittest
from unittest.mock import patch

from client.application.recovery_transfer import TransferReview
from client.ui.transfer_review import confirm_transfer


class TransferReviewTests(unittest.TestCase):
    def test_requires_explicit_confirmation(self):
        review = TransferReview("source", "target", "1" * 64, "2" * 64, "3" * 64, "4" * 64,
                                "backup.enc", True, 123, "5" * 64)
        with patch("client.ui.transfer_review.messagebox.askyesno", return_value=False) as prompt:
            self.assertFalse(confirm_transfer(None, object()))
            prompt.assert_not_called()
            self.assertFalse(confirm_transfer(None, review))
            self.assertEqual(prompt.call_args.kwargs["default"], "no")
            text = prompt.call_args.args[1]
            for field in (review.source_x, review.source_ed, review.target_x, review.target_ed, review.backup_ref):
                self.assertIn(field, text)
            self.assertNotIn(review.challenge_digest, text)
