from Crypto.Util import number
from random import randint
from secrets import randbelow
from print_color import print

def generate_group():
    """
    Generates a group of prime order q, with a generator g and a prime p such that p = kq + 1 for some integer k.
    Returns:
        q (int): A prime number representing the order of the group.
        p (int): A prime number such that p = kq + 1 for some integer k.
        g (int): A generator of the group.
    """
    q = 0
    p = 0
    g = -1

    # Generate a prime q
    while q < 2**124:
        q = number.getPrime(1024)
        print(f"{q}\n\n", tag_color='yellow', tag="q", color='white', background="grey")
    
    # Generate a prime p TODO: improve this efficiency and security of this math this is cursed as hell
    k = 0

    while True:
        k = randint(48080, 2**2047)
        p = k * q + 1
        if number.isPrime(p):
            break
    print(f"{p}\n\n", tag_color='yellow', tag="p", color='white', background="grey")

    while True:
        a = randbelow(p - 3) + 2  # Random integer from 2 through p-2
        g = pow(a, k, p)         # k = (p-1)//q
        if g != 1:
            break

    # TODO: REDO THIS SECTION OR MAKE IT EASIER TO EXPLAIN
    print(f"{g}]\n\n\n\n", tag_color='yellow', tag="g", color='white', background="grey")

    assert pow(g, q, p) == 1
    return q, p, g

