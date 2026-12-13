import unittest
from service import list_decisions
class Contract(unittest.TestCase):
    def test_limit_cannot_disable_pagination(self):
        class Database:
            def execute(self,*args): self.fail("unexpected database call")
        for value in (0,-1,True,101):
            with self.assertRaisesRegex(ValueError,'Invalid page limit'):
                list_decisions(Database(),value)
