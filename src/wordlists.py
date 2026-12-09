"""Curated wordlists and precomputed pattern tables for analysis and generation."""

from __future__ import annotations

from typing import Final

# ── Top commonly breached / predictable passwords (lowercase) ─────────────
COMMON_PASSWORDS: Final[frozenset[str]] = frozenset(
    {
        "1234",
        "12345",
        "123456",
        "1234567",
        "12345678",
        "123456789",
        "1234567890",
        "123123",
        "123321",
        "111111",
        "000000",
        "654321",
        "666666",
        "888888",
        "987654321",
        "abc123",
        "abcdef",
        "admin",
        "admin123",
        "administrator",
        "ashley",
        "baseball",
        "basketball",
        "batman",
        "charlie",
        "cheese",
        "chocolate",
        "coffee",
        "computer",
        "daniel",
        "default",
        "dragon",
        "flower",
        "football",
        "freedom",
        "friends",
        "fuckyou",
        "george",
        "ginger",
        "google",
        "guest",
        "hello",
        "hello123",
        "hockey",
        "hunter",
        "iloveyou",
        "internet",
        "jennifer",
        "jessica",
        "jordan",
        "joshua",
        "killer",
        "letmein",
        "liverpool",
        "login",
        "lovely",
        "loveme",
        "master",
        "matrix",
        "michael",
        "monkey",
        "mustang",
        "nintendo",
        "orange",
        "pass",
        "pass123",
        "pass1234",
        "passw0rd",
        "password",
        "password1",
        "password12",
        "password123",
        "password1234",
        "password!",
        "pepper",
        "pokemon",
        "princess",
        "purple",
        "qazwsx",
        "qwerty",
        "qwerty123",
        "qwertyuiop",
        "robert",
        "root",
        "secret",
        "shadow",
        "soccer",
        "solo",
        "starwars",
        "summer",
        "sunshine",
        "superman",
        "taylor",
        "test",
        "test123",
        "testing",
        "thomas",
        "tiger",
        "trustno1",
        "welcome",
        "welcome1",
        "welcome123",
        "whatever",
        "william",
        "winter",
        "zaq12wsx",
        "zxcvbnm",
    }
)

# ── Common keyboard & alphanumeric sequences (forward and reverse) ────────
_BASE_SEQUENCES: Final[tuple[str, ...]] = (
    "0123456789",
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)

SEQUENTIAL_WINDOW_SIZE: Final[int] = 4


def _build_sequential_chunks(
    sequences: tuple[str, ...], window: int = SEQUENTIAL_WINDOW_SIZE
) -> frozenset[str]:
    chunks: set[str] = set()
    for seq in sequences:
        for direction in (seq, seq[::-1]):
            for idx in range(len(direction) - window + 1):
                chunks.add(direction[idx : idx + window])
    return frozenset(chunks)


SEQUENTIAL_CHUNKS: Final[frozenset[str]] = _build_sequential_chunks(_BASE_SEQUENCES)

# ── Leetspeak normalization table (for detecting obfuscated common words) ─
LEETSPEAK_TABLE: Final[dict[int, str]] = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "8": "b",
        "3": "e",
        "1": "i",
        "!": "i",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
    }
)

# ── 256 curated, unambiguous, memorable words (8.0 bits of entropy/word) ──
PASSPHRASE_WORDS: Final[tuple[str, ...]] = (
    "Acorn", "Almond", "Alpine", "Amber", "Anchor", "Anvil", "Apple", "Apricot",
    "Arctic", "Arrow", "Aspen", "Atlas", "Aurora", "Autumn", "Badger", "Bamboo",
    "Banner", "Banyan", "Basalt", "Beacon", "Beaver", "Belfry", "Berry", "Birch",
    "Bison", "Blaze", "Blossom", "Boulder", "Bramble", "Breeze", "Bridge", "Bronze",
    "Brook", "Cactus", "Cairn", "Canopy", "Canyon", "Caravan", "Caribou", "Cascade",
    "Castle", "Cavern", "Cedar", "Chalet", "Cinder", "Citadel", "Citron", "Clover",
    "Cobalt", "Cobra", "Comet", "Compass", "Condor", "Copper", "Coral", "Cougar",
    "Crater", "Creek", "Crest", "Cricket", "Crimson", "Crown", "Crystal", "Cypress",
    "Dagger", "Dahlia", "Dawn", "Delta", "Desert", "Diamond", "Dolphin", "Dragon",
    "Drift", "Dune", "Eagle", "Eclipse", "Elm", "Ember", "Emerald", "Estuary",
    "Falcon", "Fern", "Festival", "Fjord", "Flame", "Flint", "Forest", "Forge",
    "Fossil", "Fountain", "Foxglove", "Frost", "Galaxy", "Garden", "Garnet", "Geyser",
    "Glacier", "Glade", "Glimmer", "Gorge", "Granite", "Griffin", "Grove", "Harbor",
    "Harvest", "Hawk", "Hazel", "Heather", "Helix", "Heron", "Highland", "Hollow",
    "Horizon", "Husky", "Icicle", "Indigo", "Inlet", "Island", "Ivory", "Jackal",
    "Jade", "Jaguar", "Jasper", "Juniper", "Kestrel", "Keystone", "Kingdom", "Lagoon",
    "Lantern", "Larch", "Laurel", "Lava", "Leopard", "Lichen", "Lighthouse", "Lightning",
    "Lilac", "Linden", "Lotus", "Lumber", "Lunar", "Lynx", "Magnet", "Magnolia",
    "Mammoth", "Mango", "Mantis", "Maple", "Marble", "Marigold", "Marina", "Meadow",
    "Mercury", "Mesa", "Meteor", "Mirage", "Monarch", "Monsoon", "Moss", "Mountain",
    "Mulberry", "Mustang", "Nebula", "Nectar", "Nettle", "Nomad", "North", "Nutmeg",
    "Oasis", "Obelisk", "Obsidian", "Ocean", "Ocelot", "Olive", "Onyx", "Opal",
    "Orchard", "Orchid", "Oriole", "Osprey", "Otter", "Outpost", "Palace", "Panther",
    "Papaya", "Parrot", "Pasture", "Pebble", "Pelican", "Penguin", "Peony", "Pepper",
    "Peridot", "Petal", "Phoenix", "Pillar", "Pine", "Pinnacle", "Pioneer", "Planet",
    "Plateau", "Plover", "Plum", "Polaris", "Ponder", "Poplar", "Portal", "Prairie",
    "Prism", "Puffin", "Puma", "Pyramid", "Quarry", "Quartz", "Quasar", "Quiver",
    "Raccoon", "Radiant", "Raindrop", "Ranger", "Rapids", "Raven", "Redwood", "Reef",
    "Ridge", "Ripple", "River", "Robin", "Rocket", "Rowan", "Ruby", "Saffron",
    "Salmon", "Sanctuary", "Sapphire", "Savanna", "Scarlet", "Sequoia", "Shadow", "Shelby",
    "Sierra", "Silver", "Skylark", "Slate", "Snowfall", "Solstice", "Sparrow", "Spectra",
    "Spruce", "Starling", "Storm", "Summit", "Sunbeam", "Thunder", "Tiger", "Velvet",
)
