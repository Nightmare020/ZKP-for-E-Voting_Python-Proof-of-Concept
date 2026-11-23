import hashlib
from typing import ByteString

def encode_value(value: int | str) -> bytes:
    """
    Encodes an int or str into bytes as: type tag + 8-byte length + data.
    The tag and length make the encoding unambiguous, so that the same bytes are produced for different types of values.
    Args:
        value (int or str): The value to encode.
    Returns:
            bytes: The encoded value.
    """

    # Encode the value based on its type
    if isinstance(value, int):
        """
        Convert the integer to bytes, using big-endian byte order
        As 1 byte = 8 bits, this expression calculates the number of bytes needed
        We add 7 to the bit length to ensure that we round up to the nearest byte if there are any leftover bits
        """
        data = value.to_bytes((value.bit_length() + 7) // 8, "big")
        # Add a type tag for integers
        tag = b"I"
    elif isinstance(value, str):
        # Encode the string to bytes using UTF-8 encoding
        data = value.encode("utf-8")
        # Add a type tag for strings
        tag = b"S"
    else:
        raise TypeError("Cannot hash value of type {type(value)}.")

    # Return the encoded value as: type tag + 8-byte length + data
    return tag + len(data).to_bytes(8, "big") + data

def hash_to_challenge(q: int, *values: int | str) -> int:
    """
    Hashes a sequence of values into a challenge suitable for cryptographic use.
    Args:
        q (int): The modulus for the challenge.
        *values: The values to hash.
    Returns:
        int: The hashed challenge.
    """
    # Encode each value and concatenate them
    encoded = b"".join(encode_value(value) for value in values)
    
    # Hash the concatenated bytes using SHA-256 and convert to an integer modulo q
    digest = hashlib.sha256(encoded).digest()
    return int.from_bytes(digest, "big") % q