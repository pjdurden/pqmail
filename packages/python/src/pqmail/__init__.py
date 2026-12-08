"""pqmail: post-quantum encrypted, signed text messages for ordinary email."""
from .armor import KEY_BEGIN, KEY_END, MSG_BEGIN, MSG_END, Block, armor_key, armor_message, find_blocks
from .format import VERSION, Identity, Message, PQMailError, PublicKey, decrypt, encrypt, new_master
from .vault import DEFAULT_KDF, WrongPassphrase, open_master, seal_master

__version__ = "0.1.0"

__all__ = [
    "Identity", "PublicKey", "Message", "PQMailError", "WrongPassphrase", "Block",
    "encrypt", "decrypt", "new_master", "find_blocks", "armor_message", "armor_key",
    "seal_master", "open_master", "DEFAULT_KDF", "VERSION",
    "MSG_BEGIN", "MSG_END", "KEY_BEGIN", "KEY_END",
]
