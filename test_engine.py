import unittest
from pathlib import Path
from engine import parse,detect
class Tests(unittest.TestCase):
    def test_demo(self):
        rows=parse(Path(__file__).with_name('sample.csv').read_text()); a=detect(rows)
        self.assertEqual(len(rows),9); self.assertEqual([x['severity'] for x in a],['Medium','High'])
    def test_threshold(self):
        self.assertEqual(detect(parse(Path(__file__).with_name('sample.csv').read_text()),6),[])
    def test_window(self):
        self.assertEqual(detect(parse(Path(__file__).with_name('sample.csv').read_text()),5,1),[])
    def test_invalid(self):
        with self.assertRaises(ValueError): parse('wrong,columns\na,b')
if __name__=='__main__': unittest.main()
