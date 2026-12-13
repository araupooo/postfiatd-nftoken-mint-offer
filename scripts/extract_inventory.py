#!/usr/bin/env python3
"""Extract NFToken mint/offer inventory from pinned postfiatd.
Reads pinned input files (git objects via run_all.sh or clean checkout),
emits nftoken-inventory.md + scripts/outputs/inventories.json.
Constants asserted; anchors pinned by committed-output diff.
SPDX-License-Identifier: MIT
"""
import argparse, json, re, sys
from pathlib import Path
PIN="0085a1ff885d6a446369cf73a4430f75af22be55"
INPUT_FILES=[
 "include/xrpl/protocol/nft.h","include/xrpl/protocol/Protocol.h",
 "include/xrpl/protocol/Rate.h","src/libxrpl/protocol/Rate2.cpp",
 "include/xrpl/protocol/TxFlags.h","include/xrpl/protocol/LedgerFormats.h",
 "include/xrpl/protocol/detail/transactions.macro",
 "include/xrpl/protocol/detail/ledger_entries.macro",
 "include/xrpl/protocol/detail/features.macro",
 "include/xrpl/protocol/TER.h","src/libxrpl/protocol/TER.cpp",
 "src/xrpld/app/tx/detail/NFTokenMint.cpp",
 "src/xrpld/app/tx/detail/NFTokenBurn.cpp",
 "src/xrpld/app/tx/detail/NFTokenCreateOffer.cpp",
 "src/xrpld/app/tx/detail/NFTokenCancelOffer.cpp",
 "src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp",
 "src/xrpld/app/tx/detail/NFTokenModify.cpp",
 "src/xrpld/app/tx/detail/NFTokenUtils.cpp",
 "src/xrpld/rpc/detail/Handler.cpp",
]
# (label, file, regex) anchor must match exactly one+ line; first line recorded
ANCHORS=[
 ("cipheredTaxon LCG","include/xrpl/protocol/nft.h",r"384160001 \* tokenSeq\) \+ 2459"),
 ("getFlags offset","include/xrpl/protocol/nft.h",r"memcpy\(&flags, id\.begin\(\), 2\)"),
 ("getTransferFee offset","include/xrpl/protocol/nft.h",r"id\.begin\(\) \+ 2, 2"),
 ("getTaxon offset","include/xrpl/protocol/nft.h",r"id\.begin\(\) \+ 24, 4"),
 ("getSerial offset","include/xrpl/protocol/nft.h",r"id\.begin\(\) \+ 28, 4"),
 ("getIssuer offset","include/xrpl/protocol/nft.h",r"fromVoid\(id\.data\(\) \+ 4\)"),
 ("maxTransferFee","include/xrpl/protocol/Protocol.h",r"maxTransferFee = 50000"),
 ("fee tenth-bp comment","include/xrpl/protocol/Protocol.h",r"tenths of"),
 ("dirMaxTokensPerPage","include/xrpl/protocol/Protocol.h",r"dirMaxTokensPerPage = 32"),
 ("maxTokenOfferCancelCount","include/xrpl/protocol/Protocol.h",r"maxTokenOfferCancelCount = 500"),
 ("maxDeletableTokenOfferEntries","include/xrpl/protocol/Protocol.h",r"maxDeletableTokenOfferEntries = 500"),
 ("maxTokenURILength","include/xrpl/protocol/Protocol.h",r"maxTokenURILength = 256"),
 ("transferFeeAsRate comment bp","include/xrpl/protocol/Rate.h",r"transfer fee \(in basis points\)"),
 ("transferFeeAsRate impl","src/libxrpl/protocol/Rate2.cpp",r"fee\) \* 10000"),
 ("Rate billion","include/xrpl/protocol/Rate.h",r"fractions of 1 billion"),
 ("tfBurnable","include/xrpl/protocol/TxFlags.h",r"tfBurnable\s+= 0x00000001"),
 ("tfTransferable","include/xrpl/protocol/TxFlags.h",r"tfTransferable\s+= 0x00000008"),
 ("tfMutable","include/xrpl/protocol/TxFlags.h",r"tfMutable\s+= 0x00000010"),
 ("mint mask","include/xrpl/protocol/TxFlags.h",r"tfNFTokenMintMask ="),
 ("sell flag","include/xrpl/protocol/TxFlags.h",r"tfSellNFToken\s+= 0x00000001"),
 ("mint fee bound","src/xrpld/app/tx/detail/NFTokenMint.cpp",r"f > maxTransferFee"),
 ("mint fee needs transferable","src/xrpld/app/tx/detail/NFTokenMint.cpp",r"f > 0u && !ctx\.tx\.isFlag\(tfTransferable\)"),
 ("mint URI bound","src/xrpld/app/tx/detail/NFTokenMint.cpp",r"uri->length\(\) > maxTokenURILength"),
 ("createNFTokenID","src/xrpld/app/tx/detail/NFTokenMint.cpp",r"^NFTokenMint::createNFTokenID\("),
 ("remint first seq","src/xrpld/app/tx/detail/NFTokenMint.cpp",r"root->at\(sfFirstNFTokenSequence\) ="),
 ("mint offer gate","src/xrpld/app/tx/detail/NFTokenMint.cpp",r"featureNFTokenMintOffer\) \|\| !hasOfferFields"),
 ("burn permission","src/xrpld/app/tx/detail/NFTokenBurn.cpp",r"flagBurnable\)\)"),
 ("burn offer cap comment","src/xrpld/app/tx/detail/NFTokenBurn.cpp",r"Delete up to 500 offers in total"),
 ("cancel count bound","src/xrpld/app/tx/detail/NFTokenCancelOffer.cpp",r"ids\.size\(\) > maxTokenOfferCancelCount"),
 ("cancel duplicates","src/xrpld/app/tx/detail/NFTokenCancelOffer.cpp",r"adjacent_find"),
 ("accept brokerfee preflight","src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp",r"\*bf <= beast::zero"),
 ("brokered sell<=buy","src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp",r"\(\*so\)\[sfAmount\] > \(\*bo\)\[sfAmount\]\)"),
 ("broker fee bound","src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp",r"brokerFee >= \(\*bo\)\[sfAmount\]"),
 ("brokered issuer after broker comment","src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp",r"issuer's cut is calculated from what remains"),
 ("direct issuer cut","src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp",r"auto const cut = multiply\(amount, nft::transferFeeAsRate\(fee\)\)"),
 ("modify extra gate","src/xrpld/app/tx/detail/NFTokenModify.cpp",r"featureNonFungibleTokensV1_1"),
 ("modify mutable","src/xrpld/app/tx/detail/NFTokenModify.cpp",r"flagMutable\)\)"),
 ("offer preflight neg","src/xrpld/app/tx/detail/NFTokenUtils.cpp",r"amount\.negative\(\) && rules\.enabled\(fixNFTokenNegOffer\)"),
 ("offer preflight onlyxrp","src/xrpld/app/tx/detail/NFTokenUtils.cpp",r"nftFlags & nft::flagOnlyXRP"),
 ("offer owner sell rule","src/xrpld/app/tx/detail/NFTokenUtils.cpp",r"owner\.has_value\(\) == isSellOffer"),
 ("offer reserve","src/xrpld/app/tx/detail/NFTokenUtils.cpp",r"accountReserve\(\(\*acct\)\[sfOwnerCount\] \+ 1\)"),
 ("offer ownercount +1","src/xrpld/app/tx/detail/NFTokenUtils.cpp",r"adjustOwnerCount\(view, view\.peek\(acctKeylet\), 1, j\)"),
 ("delete offer tf flag test","src/xrpld/app/tx/detail/NFTokenUtils.cpp",r"\(\*offer\)\[sfFlags\] & tfSellNFToken\)"),
 ("merge pages bound","src/xrpld/app/tx/detail/NFTokenUtils.cpp",r"p1arr\.size\(\) \+ p2arr\.size\(\) > dirMaxTokensPerPage"),
 ("account_nfts RPC","src/xrpld/rpc/detail/Handler.cpp",r'\{"account_nfts"'),
 ("nft_buy_offers RPC","src/xrpld/rpc/detail/Handler.cpp",r'\{"nft_buy_offers"'),
 ("nft_sell_offers RPC","src/xrpld/rpc/detail/Handler.cpp",r'\{"nft_sell_offers"'),
]
EXPECTED={"maxTransferFee":50000,"dirMaxTokensPerPage":32,"maxTokenOfferCancelCount":500,
 "maxDeletableTokenOfferEntries":500,"maxTokenURILength":256}
def fail(m): print(f"extract_inventory: FAIL: {m}",file=sys.stderr); sys.exit(1)
def main():
 ap=argparse.ArgumentParser(); ap.add_argument("--source",required=True); ap.add_argument("--out",required=True)
 a=ap.parse_args(); src,out=Path(a.source),Path(a.out); texts={}
 for rel in INPUT_FILES:
  p=src/rel
  if not p.is_file(): fail(f"missing input {rel}")
  texts[rel]=p.read_text()
 constants={}
 for name in EXPECTED:
  m=re.search(rf"{name}\s*=\s*(\d+)",texts["include/xrpl/protocol/Protocol.h"])
  if not m: fail(f"constant {name} not found")
  constants[name]=int(m.group(1))
  if constants[name]!=EXPECTED[name]: fail(f"{name}={constants[name]} != {EXPECTED[name]}")
 # transactions
 txs=[]
 for m in re.finditer(r"TRANSACTION\((ttNFTOKEN_\w+),\s*(\d+),\s*(\w+),\s*\n\s*Delegation::\w+,\s*\n\s*(\w+),",texts["include/xrpl/protocol/detail/transactions.macro"]):
  txs.append({"type":m.group(1),"code":int(m.group(2)),"name":m.group(3),"gate":m.group(4)})
 if [t["code"] for t in txs]!=[25,26,27,28,29,61]: fail(f"tx codes {[t['code'] for t in txs]}")
 # ledger entries
 entries=[]
 for m in re.finditer(r"LEDGER_ENTRY\((ltNFTOKEN_\w+),\s*(0x[0-9A-Fa-f]+),\s*(\w+),",texts["include/xrpl/protocol/detail/ledger_entries.macro"]):
  entries.append({"type":m.group(1),"code":m.group(2),"name":m.group(3)})
 if len(entries)!=2: fail(f"entries {entries}")
 # features
 feats=[]
 for m in re.finditer(r"XRPL_(FEATURE|FIX)\s*\(\s*(\w*(?:NFToken|NonFungibleTokens|DynamicNFT)\w*),",texts["include/xrpl/protocol/detail/features.macro"]):
  feats.append({"kind":m.group(1),"name":m.group(2)})
 # flags
 flags={}
 for name in ["tfBurnable","tfOnlyXRP","tfTrustLine","tfTransferable","tfMutable","tfSellNFToken"]:
  m=re.search(rf"{name}\s+= (0x[0-9A-Fa-f]+)",texts["include/xrpl/protocol/TxFlags.h"])
  if not m: fail(f"flag {name}")
  flags[name]=int(m.group(1),16)
 # result codes
 codes=sorted(set(re.findall(r"\b(?:tem|tec|tef)[A-Z_]*NFTOKEN[A-Z_]*\b",texts["include/xrpl/protocol/TER.h"])))
 rpc=[r for r in ["account_nfts","nft_buy_offers","nft_sell_offers"] if f'{{"{r}"' in texts["src/xrpld/rpc/detail/Handler.cpp"]]
 if len(rpc)!=3: fail(f"rpc {rpc}")
 anchors=[]
 for label,rel,pat in ANCHORS:
  hits=[i+1 for i,ln in enumerate(texts[rel].splitlines()) if re.search(pat,ln)]
  if len(hits)!=1: fail(f"anchor {label} matches {hits} in {rel}, expected exactly 1")
  anchors.append({"label":label,"file":rel,"line":hits[0],
   "permalink":f"https://github.com/postfiatorg/postfiatd/blob/{PIN}/{rel}#L{hits[0]}"})
 data={"pinned_commit":PIN,"input_files":INPUT_FILES,"constants":constants,
  "transactions":txs,"ledger_entries":entries,"features":feats,"flags":flags,
  "result_codes":codes,"rpc":rpc,"anchors":anchors}
 (out/"scripts"/"outputs").mkdir(parents=True,exist_ok=True)
 (out/"scripts"/"outputs"/"inventories.json").write_text(json.dumps(data,indent=2,sort_keys=True)+"\n")
 L=[f"# NFToken Inventory (pinned {PIN})","",
  "Generated by scripts/extract_inventory.py from pinned git objects; do not edit by hand.","",
  "## Constants",""]+[f"- {k} = {v}" for k,v in sorted(constants.items())]+["",
  "## Transactions",""]+[f"- {t['name']} {t['type']} code {t['code']} gate {t['gate']}" for t in txs]+["",
  "## Ledger entries",""]+[f"- {e['name']} {e['type']} code {e['code']}" for e in entries]+["",
  "## Feature/fix rows",""]+[f"- {f['kind']} {f['name']}" for f in feats]+["",
  "## Flags",""]+[f"- {k} = 0x{v:08x}" for k,v in flags.items()]+["",
  "## Result codes",""]+[f"- {c}" for c in codes]+["",
  "## RPC",""]+[f"- {r}" for r in rpc]+["",
  "## Anchors",""]+[f"- {x['label']}: {x['file']}:{x['line']} {x['permalink']}" for x in anchors]+[""]
 (out/"nftoken-inventory.md").write_text("\n".join(L))
 print(f"extract_inventory: pinned commit {PIN}")
 print(f"extract_inventory: input files {len(INPUT_FILES)}")
 print(f"extract_inventory: constants {len(constants)} asserted")
 for k in sorted(constants): print(f"extract_inventory: constant {k}={constants[k]}")
 print(f"extract_inventory: NFToken transactions {len(txs)} codes {[t['code'] for t in txs]}")
 print(f"extract_inventory: ledger entries {len(entries)} {[e['type'] for e in entries]}")
 print(f"extract_inventory: feature rows {len(feats)}")
 print(f"extract_inventory: flags {len(flags)}")
 print(f"extract_inventory: result codes {len(codes)} {codes}")
 print(f"extract_inventory: rpc {rpc}")
 print(f"extract_inventory: anchors {len(anchors)} resolved")
 print("extract_inventory: ALL CHECKS PASSED")
if __name__=="__main__": main()
