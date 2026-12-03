#!/usr/bin/env python3
"""No-network regressions for invocation-inclusive acceptance deadlines."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_lifecycle_churn as churn


class DeadlineTests(unittest.TestCase):
    def test_completed_sql_after_deadline_is_not_a_pass(self):
        session = object.__new__(churn.Session)
        session.shell = False
        session.log = Mock()
        session.log.stat.return_value = SimpleNamespace(st_size=0)
        session.log.read_text.return_value = '42\ndone_fixed\n'
        session.p = Mock()
        # Simulate an immediately visible successful SQL response after a stall.
        with patch.object(churn.secrets, 'token_hex', return_value='fixed'), \
             patch.object(churn.time, 'monotonic', side_effect=[0, 5.001]):
            with self.assertRaises(TimeoutError):
                session.query('SELECT 42')

    def test_true_backend_condition_after_deadline_is_not_a_pass(self):
        lab = object.__new__(churn.ChurnLab)
        with patch.object(churn.time, 'monotonic', side_effect=[0, 5.001]):
            with self.assertRaises(TimeoutError):
                lab.wait(lambda: True)


if __name__ == '__main__':
    unittest.main()
