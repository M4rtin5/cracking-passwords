import argparse
import csv
import hashlib
import itertools
import string
import time
import bcrypt
from Crypto.Hash import MD4
#characters used for mask and bruteforce attacks
ZNAKY = {
    'l': string.ascii_lowercase,
    'u': string.ascii_uppercase,
    'd': string.digits,
    's': '!@#$%^&*',
}
ZNAKY['a'] = ZNAKY['l'] + ZNAKY['u'] + ZNAKY['d'] + ZNAKY['s']
def nacitaj_hashe(subor):
    with open(subor, encoding='utf-8-sig') as f:
        return {riadok.strip().lower() for riadok in f if riadok.strip()}
def slovnik(subor):
    #RockYou may contain characters not from UTF-8
    with open(subor, encoding='latin-1') as f:
        for riadok in f:
            heslo = riadok.rstrip('\r\n')
            if heslo:
                yield heslo
def uprav_heslo(heslo, pravidla):
    #custom basic rules
    yield heslo
    if pravidla in ('basic', 'all'):
        yield heslo.capitalize()
        yield heslo.upper()
        yield heslo + '1'
        yield heslo + '123'
        yield heslo + '!'
    if pravidla in ('leet', 'all'):
        #replacing selected letters with common substitutions
        prevod = str.maketrans('aeios', '43105')
        yield heslo.lower().translate(prevod)
    if pravidla in ('years', 'all'):
        #append years and its variations
        for rok in range(2020, 2031):
            yield heslo + str(rok)
            yield heslo + str(rok) + '!'
            yield heslo.capitalize() + str(rok) + '!'
def kandidati_maska(maska):
    moznosti = []
    i = 0
    #cconverting mask symbols into their character sets
    while i < len(maska):
        if maska[i] == '?':
            if i + 1 >= len(maska) or maska[i + 1] not in ZNAKY:
                raise ValueError('Neplatna maska: pouzi ?l, ?u, ?d, ?s alebo ?a')
            moznosti.append(ZNAKY[maska[i + 1]])
            i += 2
        else:
            moznosti.append(maska[i])
            i += 1
    for kombinacia in itertools.product(*moznosti):
        yield ''.join(kombinacia)
def kandidati_brute(znaky, max_dlzka):
    for dlzka in range(1, max_dlzka + 1):
        for kombinacia in itertools.product(znaky, repeat=dlzka):
            yield ''.join(kombinacia)
def priprav_kandidatov(args):
    #selecting the method
    if args.mode == 'dictionary':
        return slovnik(args.wordlist)
    if args.mode == 'rules':
        return (uprava for heslo in slovnik(args.wordlist)
                for uprava in uprav_heslo(heslo, args.ruleset))
    if args.mode == 'mask':
        return kandidati_maska(args.mask)
    return kandidati_brute(args.charset, args.max_length)
def hash_hesla(heslo, algoritmus):
    if algoritmus == 'ntlm':
        return MD4.new(heslo.encode('utf-16le')).hexdigest()
    return hashlib.new(algoritmus, heslo.encode('utf-8')).hexdigest()
def benchmark(algoritmus, pocet=1000000, opakovania=3):
    #bcrypt is tested with fewer iterations due to its cost
    if algoritmus == 'bcrypt':
        pocet = 100       
    vysledky = []
    if algoritmus == 'bcrypt':
        heslo = b'TestPassword123!'
        salt = bcrypt.gensalt(rounds=4)
    for i in range(opakovania):
        start = time.perf_counter()
        for _ in range(pocet):
            if algoritmus == 'bcrypt':
                bcrypt.hashpw(heslo, salt)
            else:
                hash_hesla('TestPassword123!', algoritmus)
        cas = time.perf_counter() - start
        rychlost = pocet / cas
        vysledky.append(rychlost)
        print(f'Run {i + 1}: {rychlost:,.0f} hashes/s ({cas:.3f} s)')
    priemer = sum(vysledky) / len(vysledky)
    print(f'Average: {priemer:,.0f} hashes/s')
    print(f'Average: {priemer / 1000000:.4f} MH/s')
def testuj(args):
    #salted MD5 is hash:salt, where hash = MD5(password + salt)
    if args.algorithm == 'md5_salted':
        with open(args.hashes, encoding='utf-8-sig') as f:
            ciele = {tuple(riadok.strip().split(':', 1)) for riadok in f if riadok.strip()}
        if any(len(polozka) != 2 for polozka in ciele):
            raise ValueError('Salted MD5 musi mat format hash:salt')
    elif args.algorithm == 'bcrypt':
        with open(args.hashes, encoding='utf-8-sig') as f:
            ciele = {riadok.strip().encode() for riadok in f if riadok.strip()}
    #run benchmark for all supported algorithms
    if args.benchmark:
        for algoritmus in ['md5', 'sha256', 'sha512', 'ntlm', 'bcrypt']:
            print(f'\nBenchmark: {algoritmus.upper()}')
            benchmark(algoritmus)
        return
    if not args.hashes:
        parser.error('Zadaj --hashes')
    else:
        ciele = nacitaj_hashe(args.hashes)
    if not ciele:
        raise ValueError('Subor s hashmi je prazdny')
    zostava = ciele.copy()
    najdene = {}
    pokusy = 0
    start = time.perf_counter()
    stav = 'EXHAUSTED'
    try:
        for heslo in priprav_kandidatov(args):
            if args.timeout and time.perf_counter() - start >= args.timeout:
                stav = 'TIMEOUT'
                break
            pokusy += 1
            if args.algorithm == 'md5_salted':
                for ciel in list(zostava):
                    digest, salt = ciel
                    if hashlib.md5((heslo + salt).encode()).hexdigest() == digest:
                        najdene[ciel] = heslo
                        zostava.remove(ciel)
            elif args.algorithm == 'bcrypt':
                for ciel in list(zostava):
                    if bcrypt.checkpw(heslo.encode(), ciel):
                        najdene[ciel] = heslo
                        zostava.remove(ciel)
            else:
                digest = hash_hesla(heslo, args.algorithm)
                if digest in zostava:
                    najdene[digest] = heslo
                    zostava.remove(digest)
            if not zostava:
                stav = 'CRACKED'
                break
    except KeyboardInterrupt:
        stav = 'INTERRUPTED'
    cas = time.perf_counter() - start
    pocet = len(najdene)
    spolu = len(ciele)
    rychlost = pokusy / cas if cas else 0
    print(f'Status: {stav}')
    print(f'Recovered: {pocet}/{spolu} ({pocet / spolu * 100:.1f} %)')
    print(f'Candidates: {pokusy}')
    print(f'Time: {cas:.3f} s')
    print(f'Speed: {rychlost:.0f} candidates/s')
    if args.csv:
        with open(args.csv, 'a', encoding='utf-8', newline='') as f:
            writer = csv.writer(f)
            if f.tell() == 0:
                writer.writerow(['mode', 'algorithm', 'hashes', 'status', 'recovered', 'total', 'candidates', 'time_s'])
            writer.writerow([args.mode, args.algorithm, args.hashes, stav, pocet, spolu, pokusy, f'{cas:.3f}'])
def main():
    parser = argparse.ArgumentParser(description='Vlastny Python password cracker (offline test)')
    parser.add_argument('--mode', choices=['dictionary', 'rules', 'mask', 'brute'], required=True)
    parser.add_argument('--algorithm', choices=['md5', 'sha1', 'sha256', 'sha512', 'ntlm', 'md5_salted', 'bcrypt'], default='md5')
    parser.add_argument('--hashes')
    parser.add_argument('--wordlist')
    parser.add_argument('--ruleset', choices=['basic', 'leet', 'years', 'all'], default='all')
    parser.add_argument('--mask')
    parser.add_argument('--charset', default=string.ascii_lowercase)
    parser.add_argument('--max-length', type=int, default=4)
    parser.add_argument('--timeout', type=float, default=120)
    parser.add_argument('--csv')
    parser.add_argument('--benchmark', action='store_true')
    args = parser.parse_args()
    if args.benchmark:
        benchmark(args.algorithm)
        return
    if args.mode in ('dictionary', 'rules') and not args.wordlist:
        parser.error('Pre dictionary/rules zadaj --wordlist')
    if args.mode == 'mask' and not args.mask:
        parser.error('Pre mask zadaj --mask')
    if args.max_length < 1:
        parser.error('--max-length musi byt aspon 1')
    try:
        testuj(args)
    except (ValueError, OSError, RuntimeError) as error:
        parser.exit(2, f'Chyba: {error}\n')
if __name__ == '__main__':
    main()