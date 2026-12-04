import unittest
from pathlib import Path
from engine import parse,spray
class SprayTests(unittest.TestCase):
    def test_scenario(self):
        rows=parse(Path(__file__).with_name('scenario.csv').read_text())
        a=spray(rows); self.assertEqual(len(a),1); self.assertEqual(a[0]['ip'],'198.51.100.42')
    def test_same_account(self):
        rows=parse(Path(__file__).with_name('sample.csv').read_text()); self.assertEqual(spray(rows),[])
    def test_window(self):
        rows=parse(Path(__file__).with_name('scenario.csv').read_text()); self.assertEqual(spray(rows,1),[])
