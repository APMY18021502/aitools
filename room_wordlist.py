#!/usr/bin/env python3
"""room_wordlist.py -- 针对学校密码规律生成定向字典.

规律 (2026-12-01 同学提供): 华人密码多为 前部字母 3-6 位 + 后部寝室门牌号.
门牌号是已知的 (目标寝室), 所以未知部分只有字母.
本脚本为给定的门牌号生成字典文件:
  - 3 位字母 + 门牌号 (17,576 条)
  - 4 位字母 + 门牌号 (456,976 条)
  合计 474,552 条, 约 5MB.
  - 5 位字母 + 门牌号 不生成文件, 用 hashcat 掩码跑 (11,881,376 条, 约 30 秒)
  - 6 位字母 + 门牌号 不生成文件, 用 hashcat 掩码跑 (308,915,776 条, 约 13 分钟,
    超出 8 分钟窗口, 仅作后备)

用法:
  python3 room_wordlist.py 1501
  python3 room_wordlist.py 1501 1601 --out room_dict.txt
  python3 room_wordlist.py 1501 --include-5   (把 5 位字母也写进文件, 约 130MB)
"""
import itertools
import string
import sys


def gen_letters(n):
    return (''.join(p) for p in itertools.product(string.ascii_lowercase, repeat=n))


def main():
    argv = sys.argv[1:]
    out = 'room_dict.txt'
    rooms = []
    include_5 = False
    i = 0
    while i < len(argv):
        if argv[i] == '--out':
            out = argv[i + 1]
            i += 2
        elif argv[i] == '--include-5':
            include_5 = True
            i += 1
        else:
            rooms.append(argv[i])
            i += 1
    if not rooms:
        print('用法: python3 room_wordlist.py <门牌号> [门牌号...] [--out 文件名] [--include-5]')
        print('例: python3 room_wordlist.py 1501')
        return 2
    total = 0
    with open(out, 'w') as f:
        for room in rooms:
            for n in (3, 4):
                for letters in gen_letters(n):
                    f.write(letters + room + '\n')
                    total += 1
            if include_5:
                for letters in gen_letters(5):
                    f.write(letters + room + '\n')
                    total += 1
    print('已生成 %s: %d 条 (3-4 位字母 + 门牌号 %s)' % (out, total, ','.join(rooms)))
    for room in rooms:
        print('5 位字母掩码: hashcat -m 22000 <hash> -a 3 "?l?l?l?l?l%s"' % room)
        print('6 位字母掩码: hashcat -m 22000 <hash> -a 3 "?l?l?l?l?l?l%s"' % room)
    print('先用字典文件跑, 再用 5 位掩码, 6 位掩码仅作后备 (约 13 分钟, 超出 8 分钟窗口)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
