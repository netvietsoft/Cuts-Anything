"""The gate's seeded sample (common.stable_sample): python3 -m unittest test_sample"""
import random
import unittest

from common import stable_sample


def population(n, seed=7):
    rng = random.Random(seed)
    return sorted({hex(0x1000 + 4 * rng.randrange(1 << 20)) for _ in range(n)}, key=lambda a: int(a, 16))


class StableSample(unittest.TestCase):
    def test_same_seed_and_population_give_the_same_sample_in_the_same_order(self):
        pop = population(5000)
        first = stable_sample(pop, 200, "gate-sample:20261119")
        self.assertEqual(first, stable_sample(list(reversed(pop)), 200, "gate-sample:20261119"))
        self.assertEqual(len(first), 200)
        self.assertEqual(len(set(first)), 200)
        self.assertTrue(set(first) <= set(pop))

    def test_another_seed_gives_another_sample(self):
        pop = population(5000)
        a = set(stable_sample(pop, 200, "gate-sample:20261119"))
        b = set(stable_sample(pop, 200, "gate-sample:20261120"))
        # Two independent 200-of-5000 draws share 8 entries on average.
        self.assertLess(len(a & b), 40)

    def test_a_population_smaller_than_the_size_is_returned_whole(self):
        pop = population(50)
        self.assertEqual(sorted(stable_sample(pop, 200, "s")), sorted(pop))
        self.assertEqual(stable_sample([], 200, "s"), [])

    def test_an_entry_that_leaves_takes_at_most_itself_out_of_the_sample(self):
        pop = population(5000)
        before = stable_sample(pop, 200, "s")
        outside = next(a for a in pop if a not in before)
        self.assertEqual(stable_sample([a for a in pop if a != outside], 200, "s"), before)
        gone = before[17]
        after = stable_sample([a for a in pop if a != gone], 200, "s")
        self.assertEqual(after[:-1], [a for a in before if a != gone])
        self.assertNotIn(after[-1], before)

    def test_fifty_two_entries_fewer_move_about_two_of_two_hundred(self):
        # The case that reshuffled the gate: 52 of 13,957 entries left the listings.
        pop = population(13957)
        rng = random.Random(3)
        left = set(rng.sample(pop, 52))
        before = set(stable_sample(pop, 200, "s"))
        after = set(stable_sample([a for a in pop if a not in left], 200, "s"))
        self.assertEqual(len(before - after), len(before & left))
        self.assertLessEqual(len(before - after), 8)

    def test_an_entry_that_joins_displaces_at_most_one(self):
        pop = population(5000)
        before = stable_sample(pop[1:], 200, "s")
        after = stable_sample(pop, 200, "s")
        self.assertLessEqual(len(set(before) - set(after)), 1)

    def test_the_spelling_of_an_address_does_not_matter(self):
        pop = population(2000)
        upper = ["0x" + a[2:].upper().zfill(12) for a in pop]
        self.assertEqual([int(a, 16) for a in stable_sample(upper, 100, "s")],
                         [int(a, 16) for a in stable_sample(pop, 100, "s")])

    def test_the_sample_is_spread_over_the_address_range(self):
        pop = population(8000)
        picked = stable_sample(pop, 400, "s")
        index = {a: i for i, a in enumerate(pop)}
        quarters = [0, 0, 0, 0]
        for a in picked:
            quarters[4 * index[a] // len(pop)] += 1
        # Each quarter expects 100; a uniform draw stays well inside 60..140.
        self.assertTrue(all(60 <= q <= 140 for q in quarters), quarters)


if __name__ == "__main__":
    unittest.main()
