"""The gate's reference string (inventory.pick_string): python3 -m unittest test_inventory"""
import os
import tempfile
import unittest

import inventory
from mcpclient import McpError


class FakeBorer:
    def __init__(self, listings):
        self.listings = listings
        self.asked = []

    def call(self, tool, address):
        self.asked.append(address)
        text = self.listings[address]
        if text is None:
            raise McpError("no such function")
        return text


class PickString(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(prefix="cuts-pick-string-")
        os.write(fd, b'\0GODEBUG: value "allowmultiplevcscryptocustomrand\0cannot add more objects\0')
        os.close(fd)

    def tearDown(self):
        os.unlink(self.path)

    def test_a_shortened_listing_is_used_as_its_prefix(self):
        # macho-arm64-gofmt 0x1000dbb70: Borer printed "allowmultiple..." for "allowmultiplevcs".
        borer = FakeBorer({"0x1": '0x128883 "allowmultiple..."'})
        self.assertEqual(inventory.pick_string(borer, ["0x1"], self.path),
                         {"function": "0x1", "text": "allowmultiple", "prefix": True})

    def test_a_shortened_listing_the_file_does_not_hold_is_skipped(self):
        borer = FakeBorer({"0x1": '0x1 "nowhereinfile..."', "0x2": None,
                           "0x3": '# "comment line is skipped"\n0x9 "cannot add more objects"'})
        self.assertEqual(inventory.pick_string(borer, ["0x1", "0x2", "0x3"], self.path),
                         {"function": "0x3", "text": "cannot add more objects"})
        self.assertEqual(borer.asked, ["0x1", "0x2", "0x3"])

    def test_without_a_file_the_listing_alone_decides(self):
        borer = FakeBorer({"0x1": '0x128883 "allowmultiple..."'})
        self.assertEqual(inventory.pick_string(borer, ["0x1"]), {"function": "0x1", "text": "allowmultiple..."})

    def test_no_candidate_in_the_file_gives_none(self):
        borer = FakeBorer({"0x1": '0x1 "not in this file at all"'})
        self.assertIsNone(inventory.pick_string(borer, ["0x1"], self.path))


if __name__ == "__main__":
    unittest.main()
