#!/usr/bin/env python3
"""Deterministic NFToken model harness (stdlib only).
Models pinned postfiatd 0085a1ff rules traced in nftoken-report.md.
Amounts are exact rationals (Fraction); C++ STAmount rounding is NOT
modelled bit-exactly. Per-case SHA-256 over id+name+inputs+result.
SPDX-License-Identifier: MIT
"""
import hashlib
from fractions import Fraction
CASES=[]; FAIL=0; SEMANTIC=[]
def case(name,inputs,result,expected):
 global FAIL
 ok=result==expected
 if not ok: FAIL+=1
 cid=len(CASES)+1
 payload=f"{cid}|{name}|{inputs}|{result}"
 digest=hashlib.sha256(payload.encode()).hexdigest()
 CASES.append(digest); SEMANTIC.append((inputs,result))
 print(f"case {cid:03d} {name} inputs={inputs} result={result} "
       f"{'PASS' if ok else 'FAIL expected='+str(expected)} sha256={digest}")

MAXFEE=50000; MAXURI=256; PAGE=32; CANCEL=500; DELETABLE=500
BURN,ONLYXRP,TRUST,TRANSFER,MUTABLE=1,2,4,8,16
# 1. fee conversion: rate=fee*10000/1e9=fee/100000 (Rate2.cpp, Rate.h)
for fee,rate,pct in [(0,"0","0"),(1,"1/100000","1/1000"),(10,"1/10000","1/100"),
 (100,"1/1000","1/10"),(1000,"1/100","1"),(5000,"1/20","5"),(10000,"1/10","10"),
 (25000,"1/4","25"),(50000,"1/2","50"),(3,"3/100000","3/1000"),
 (7,"7/100000","7/1000"),(12345,"2469/20000","2469/200")]:
 case("fee_conversion",f"fee={fee}",f"rate={Fraction(fee,100000)} pct={Fraction(fee,1000)}",
      f"rate={rate} pct={pct}")
# 2. mint preflight predicate
def mint(fee,flags,uri_len,issuer_is_account):
 if fee is not None and fee>MAXFEE: return "temBAD_NFTOKEN_TRANSFER_FEE"
 if fee and not flags&TRANSFER: return "temMALFORMED"
 if issuer_is_account: return "temMALFORMED"
 if uri_len is not None and (uri_len==0 or uri_len>MAXURI): return "temMALFORMED"
 return "tesSUCCESS"
mint_cases=[(None,0,None,False,"tesSUCCESS"),(0,0,None,False,"tesSUCCESS"),
 (50000,TRANSFER,256,False,"tesSUCCESS"),(50001,TRANSFER,10,False,"temBAD_NFTOKEN_TRANSFER_FEE"),
 (65535,TRANSFER,10,False,"temBAD_NFTOKEN_TRANSFER_FEE"),(1,0,10,False,"temMALFORMED"),
 (1,BURN,10,False,"temMALFORMED"),(1,TRANSFER|BURN,10,False,"tesSUCCESS"),
 (0,0,0,False,"temMALFORMED"),(0,0,257,False,"temMALFORMED"),(0,0,1,False,"tesSUCCESS"),
 (0,0,255,False,"tesSUCCESS"),(None,0,None,True,"temMALFORMED"),
 (100,TRANSFER,10,True,"temMALFORMED"),(50000,TRANSFER|ONLYXRP|MUTABLE,256,False,"tesSUCCESS")]
for fee,fl,uri,iss,exp in mint_cases:
 case("mint_preflight",f"fee={fee} flags={fl} uri={uri} issuerIsAcct={iss}",mint(fee,fl,uri,iss),exp)
# 3. ID packing: flags2 fee2 issuer20 cipheredTaxon4 serial4 big-endian
def cipher(seq,taxon): return (taxon ^ ((384160001*seq+2459)&0xFFFFFFFF))&0xFFFFFFFF
def make_id(flags,fee,issuer,taxon,seq):
 return (flags.to_bytes(2,"big")+fee.to_bytes(2,"big")+issuer+
         cipher(seq,taxon).to_bytes(4,"big")+seq.to_bytes(4,"big")).hex()
def parse_id(h):
 b=bytes.fromhex(h); seq=int.from_bytes(b[28:32],"big")
 return (int.from_bytes(b[0:2],"big"),int.from_bytes(b[2:4],"big"),b[4:24].hex(),
         cipher(seq,int.from_bytes(b[24:28],"big")),seq)
iss=bytes(range(20))
for flags,fee,taxon,seq in [(0,0,0,0),(9,1000,42,7),(31,50000,0xFFFFFFFF,0xFFFFFFFF),
 (8,1,123456,999),(1,0,5,2**31),(16,25000,77,12345)]:
 h=make_id(flags,fee,iss,taxon,seq); p=parse_id(h)
 case("id_roundtrip",f"flags={flags} fee={fee} taxon={taxon} seq={seq}",
      f"id={h} parsed={p}",f"id={h} parsed={(flags,fee,iss.hex(),taxon,seq)}")
for seq,taxon in [(0,0),(1,0),(0,1),(10,10),(2**32-1,2**32-1),(123,456),(999999,1)]:
 c=cipher(seq,taxon)
 case("taxon_cipher",f"seq={seq} taxon={taxon}",f"ciphered={c} back={cipher(seq,c)}",
      f"ciphered={c} back={taxon}")
# cipher is permutation in taxon for fixed seq (xor) + seq changes scramble
case("taxon_cipher_seq_matters","seq=1vs2 taxon=0",str(cipher(1,0)!=cipher(2,0)),"True")
# 4. mint flags masks: universal bits abstracted 0; allowed sets by rules
def mint_allowed(flags,remove_trustline,dynamic):
 allowed=BURN|ONLYXRP|TRANSFER
 if not remove_trustline: allowed|=TRUST
 if dynamic: allowed|=MUTABLE
 return flags & ~allowed == 0
mask_exp={(False,False):[True,True,True,False,False,False,True],
 (True,False):[True,True,False,False,False,False,True],
 (False,True):[True,True,True,True,True,False,True],
 (True,True):[True,True,False,True,False,False,True]}
for rt,dyn in [(False,False),(True,False),(False,True),(True,True)]:
 for fl,exp in zip([0,BURN,TRUST,MUTABLE,TRUST|MUTABLE,32,TRANSFER|BURN|ONLYXRP],mask_exp[(rt,dyn)]):
  case("mint_flag_mask",f"flags={fl} removeTrustline={rt} dynamic={dyn}",
       str(mint_allowed(fl,rt,dyn)),str(exp))
# 5. offer create preflight (fixNFTokenNegOffer on unless stated)
def offer_preflight(amount,native,onlyxrp,sell,exp0,owner_present,owner_is_acct,dest_is_acct,dest_present,negfix=True):
 if amount<0 and negfix: return "temBAD_AMOUNT"
 if not native:
  if onlyxrp: return "temBAD_AMOUNT"
  if amount==0: return "temBAD_AMOUNT"
 if not sell and amount==0: return "temBAD_AMOUNT"
 if exp0: return "temBAD_EXPIRATION"
 if owner_present==sell: return "temMALFORMED"
 if owner_present and owner_is_acct: return "temMALFORMED"
 if dest_present and not sell and not negfix: return "temMALFORMED"
 if dest_present and dest_is_acct: return "temMALFORMED"
 return "tesSUCCESS"
oc=[(100,True,False,True,False,False,False,False,False),
 (0,True,False,True,False,False,False,False,False),
 (0,True,False,False,False,True,False,False,False),
 (-5,True,False,True,False,False,False,False,False),
 (100,False,True,True,False,False,False,False,False),
 (0,False,False,True,False,False,False,False,False),
 (100,False,False,True,False,False,False,False,False),
 (100,True,False,True,True,False,False,False,False),
 (100,True,False,True,False,True,False,False,False),
 (100,True,False,False,False,False,False,False,False),
 (100,True,False,False,False,True,True,False,False),
 (100,True,False,False,False,True,False,False,False),
 (100,True,False,True,False,False,False,True,True),
 (100,True,False,True,False,False,False,False,True),
 (100,True,False,False,False,True,False,False,True)]
oc_exp=["tesSUCCESS","tesSUCCESS","temBAD_AMOUNT","temBAD_AMOUNT","temBAD_AMOUNT",
 "temBAD_AMOUNT","tesSUCCESS","temBAD_EXPIRATION","temMALFORMED","temMALFORMED",
 "temMALFORMED","tesSUCCESS","temMALFORMED","tesSUCCESS","tesSUCCESS"]
for args,exp in zip(oc,oc_exp):
 case("offer_create_preflight",f"amt={args[0]} native={args[1]} onlyxrp={args[2]} sell={args[3]} exp0={args[4]} owner={args[5]} ownerAcct={args[6]} destAcct={args[7]} dest={args[8]}",offer_preflight(*args),exp)
# explicit spot expectations (not self-derived)
case("offer_spot_neg_prefixed","sell amt=-1 negfix",offer_preflight(-1,True,False,True,False,False,False,False,False,True),"temBAD_AMOUNT")
case("offer_spot_neg_prefix_sell","sell amt=-1 nofix",offer_preflight(-1,True,False,True,False,False,False,False,False,False),"tesSUCCESS")
case("offer_spot_buy_dest_prefix","buy dest nofix",offer_preflight(10,True,False,False,False,True,False,False,True,False),"temMALFORMED")
case("offer_spot_buy_dest_postfix","buy dest fix",offer_preflight(10,True,False,False,False,True,False,False,True,True),"tesSUCCESS")
# 6. direct accept split
def direct(amount,fee,seller_is_issuer,buyer_is_issuer):
 if amount==0: return (Fraction(0),Fraction(0))
 cut=Fraction(amount*fee,100000)
 if cut==0 or seller_is_issuer or buyer_is_issuer: return (Fraction(0),Fraction(amount))
 return (cut,Fraction(amount)-cut)
direct_exp=[("10000","990000"),("500000","500000"),("0","1000000"),("0","0"),
 ("1/1000","99999/1000"),("0","1000000"),("0","1000000"),
 ("99999/100000","200001/100000"),("2468997531/20000","17530982469/20000"),("25","25")]
for (amt,fee,si,bi),(ec,es) in zip([(1000000,1000,False,False),(1000000,50000,False,False),
 (1000000,0,False,False),(0,50000,False,False),(100,1,False,False),
 (1000000,1000,True,False),(1000000,1000,False,True),(3,33333,False,False),
 (999999,12345,False,False),(50,50000,False,False)],direct_exp):
 cut,seller=direct(amt,fee,si,bi)
 case("direct_accept_split",f"amt={amt} fee={fee} sellerIss={si} buyerIss={bi}",
      f"issuerCut={cut} seller={seller} sum={cut+seller}",
      f"issuerCut={ec} seller={es} sum={amt}")
# 7. brokered: validate + split order broker, issuer on remainder, seller
def brokered(buy,sell,broker,fee,seller_is_issuer,buyer_is_issuer):
 if sell>buy: return "tecINSUFFICIENT_PAYMENT"
 if broker is not None:
  if broker>=buy: return "tecINSUFFICIENT_PAYMENT"
  if sell>buy-broker: return "tecINSUFFICIENT_PAYMENT"
 amt=Fraction(buy); b=Fraction(broker or 0); amt-=b
 cut=Fraction(amt*fee,100000) if amt!=0 and fee else Fraction(0)
 if seller_is_issuer or buyer_is_issuer: cut=Fraction(0)
 return f"broker={b} issuerCut={cut} seller={amt-cut} total={b+cut+(amt-cut)}"
brokered_exp=["tecINSUFFICIENT_PAYMENT","broker=0 issuerCut=0 seller=100 total=100","broker=100000 issuerCut=9000 seller=891000 total=1000000","tecINSUFFICIENT_PAYMENT","tecINSUFFICIENT_PAYMENT","tecINSUFFICIENT_PAYMENT","broker=0 issuerCut=500000 seller=500000 total=1000000","broker=200000 issuerCut=400000 seller=400000 total=1000000","broker=200000 issuerCut=0 seller=800000 total=1000000","broker=200000 issuerCut=0 seller=800000 total=1000000","tecINSUFFICIENT_PAYMENT","broker=1 issuerCut=99/10 seller=891/10 total=100"]
for (buy,sell,br,fee,si,bi),exp in zip([(100,101,None,0,False,False),(100,100,None,0,False,False),
 (1000000,900000,100000,1000,False,False),(1000000,900001,100000,1000,False,False),
 (100,50,100,0,False,False),(100,50,99,0,False,False),
 (1000000,0,None,50000,False,False),(1000000,500000,200000,50000,False,False),
 (1000000,500000,200000,50000,True,False),(1000000,500000,200000,50000,False,True),
 (100,100,1,0,False,False),(100,99,1,10000,False,False)],brokered_exp):
 r=brokered(buy,sell,br,fee,si,bi)
 case("brokered_accept",f"buy={buy} sell={sell} broker={br} fee={fee} sIss={si} bIss={bi}",r,exp)
case("brokered_spot_order","buy=1000000 broker=200000 fee=50000",
 brokered(1000000,0,200000,50000,False,False),
 "broker=200000 issuerCut=400000 seller=400000 total=1000000")
case("brokered_spot_seller_min_before_issuer","buy=100 sell=90 broker=10 fee=50000",
 brokered(100,90,10,50000,False,False),
 "broker=10 issuerCut=45 seller=45 total=100")
# 8. accept preflight
def accept_pre(bo,so,bf):
 if not bo and not so: return "temMALFORMED"
 if bf is not None:
  if not bo or not so: return "temMALFORMED"
  if bf<=0: return "temMALFORMED"
 return "tesSUCCESS"
for bo,so,bf,exp in [(False,False,None,"temMALFORMED"),(True,False,None,"tesSUCCESS"),
 (False,True,None,"tesSUCCESS"),(True,True,None,"tesSUCCESS"),
 (True,False,10,"temMALFORMED"),(False,True,10,"temMALFORMED"),
 (True,True,0,"temMALFORMED"),(True,True,-1,"temMALFORMED"),(True,True,1,"tesSUCCESS")]:
 case("accept_preflight",f"bo={bo} so={so} brokerFee={bf}",accept_pre(bo,so,bf),exp)
# 9. cancel
def cancel_pre(ids):
 if not ids or len(ids)>CANCEL: return "temMALFORMED"
 if len(set(ids))!=len(ids): return "temMALFORMED"
 return "tesSUCCESS"
for n,dup,exp in [(0,False,"temMALFORMED"),(1,False,"tesSUCCESS"),(500,False,"tesSUCCESS"),
 (501,False,"temMALFORMED"),(2,True,"temMALFORMED"),(500,True,"temMALFORMED")]:
 ids=list(range(n)); 
 if dup and n>=2: ids[-1]=ids[0]
 case("cancel_preflight",f"count={n} dup={dup}",cancel_pre(ids),exp)
def cancel_perm(exists,is_offer,expired,owner,dest):
 if not exists: return "tesSUCCESS"  # skipped in preclaim find_if
 if not is_offer: return "tecNO_PERMISSION"
 if expired or owner or dest: return "tesSUCCESS"
 return "tecNO_PERMISSION"
for args,exp in [((False,False,False,False,False),"tesSUCCESS"),
 ((True,False,True,True,True),"tecNO_PERMISSION"),
 ((True,True,True,False,False),"tesSUCCESS"),((True,True,False,True,False),"tesSUCCESS"),
 ((True,True,False,False,True),"tesSUCCESS"),((True,True,False,False,False),"tecNO_PERMISSION")]:
 case("cancel_permission",f"exists={args[0]} isOffer={args[1]} expired={args[2]} owner={args[3]} dest={args[4]}",
      cancel_perm(*args),exp)
# 10. burn permission + deletion cap
def burn_perm(owner_is_acct,burnable,issuer_is_acct,minter_is_acct,issuer_exists=True):
 if owner_is_acct: return "tesSUCCESS"
 if not burnable: return "tecNO_PERMISSION"
 if not issuer_is_acct and issuer_exists and not minter_is_acct: return "tecNO_PERMISSION"
 return "tesSUCCESS"
for args,exp in [((True,False,False,False),"tesSUCCESS"),((False,False,True,False),"tecNO_PERMISSION"),
 ((False,True,True,False),"tesSUCCESS"),((False,True,False,True),"tesSUCCESS"),
 ((False,True,False,False),"tecNO_PERMISSION"),((False,True,False,False,False),"tesSUCCESS")]:
 case("burn_permission",f"ownerAcct={args[0]} burnable={args[1]} issuerAcct={args[2]} minterAcct={args[3]} issuerExists={args[4] if len(args)>4 else True}",
      burn_perm(*args),exp)
def burn_delete(sells,buys,fix):
 if not fix:
  return "tefTOO_BIG" if sells+buys>DELETABLE else (sells,buys)
 ds=min(sells,DELETABLE); db=min(buys,DELETABLE-ds); return (ds,db)
for s,b,fix,exp in [(0,0,True,(0,0)),(600,600,True,(500,0)),(200,600,True,(200,300)),
 (499,499,True,(499,1)),(500,500,True,(500,0)),(600,600,False,"tefTOO_BIG"),(200,300,False,(200,300)),(200,301,False,"tefTOO_BIG"),(0,501,True,(0,500))]:
 case("burn_offer_deletion",f"sells={s} buys={b} fixV12={fix}",str(burn_delete(s,b,fix)),str(exp))
# 11. modify
def modify(mutable,uri_len,owner_is_acct,issuer_is_acct,minter_is_acct,issuer_exists=True):
 if owner_is_acct: return "temMALFORMED"
 if uri_len is not None and (uri_len==0 or uri_len>MAXURI): return "temMALFORMED"
 if not mutable: return "tecNO_PERMISSION"
 if not issuer_is_acct and not issuer_exists: return "tecINTERNAL"
 if not issuer_is_acct and not minter_is_acct: return "tecNO_PERMISSION"
 return "tesSUCCESS"
for args,exp in [((True,10,False,True,False),"tesSUCCESS"),((False,10,False,True,False),"tecNO_PERMISSION"),
 ((True,0,False,True,False),"temMALFORMED"),((True,257,False,True,False),"temMALFORMED"),
 ((True,None,False,True,False),"tesSUCCESS"),((True,10,True,True,False),"temMALFORMED"),
 ((True,10,False,False,True),"tesSUCCESS"),((True,10,False,False,False),"tecNO_PERMISSION"),((True,10,False,False,False,False),"tecINTERNAL")]:
 case("modify_rules",f"mutable={args[0]} uri={args[1]} ownerAcct={args[2]} issuerAcct={args[3]} minter={args[4]} issuerExists={args[5] if len(args)>5 else True}",
      modify(*args),exp)
# 12. page packing / owner count model
def merge_ok(a,b): return a+b<=PAGE
for a,b,exp in [(0,0,True),(16,16,True),(16,17,False),(32,0,True),(32,1,False),(1,31,True)]:
 case("page_merge",f"p1={a} p2={b}",str(merge_ok(a,b)),str(exp))
def pages_needed(n): return (n+PAGE-1)//PAGE if n else 0
for n,exp in [(0,0),(1,1),(31,1),(32,1),(33,2),(64,2),(65,3),(320,10),(321,11)]:
 case("page_count_lower_bound",f"tokens={n}",str(pages_needed(n)),str(exp))
# owner count: offer create +1 delete -1; token insert +1 only if new page
for before,action,exp in [(0,"offer_create",1),(5,"offer_create",6),(5,"offer_delete",4),
 (5,"token_new_page",6),(5,"token_existing_page",5),(0,"token_new_page",1)]:
 delta={"offer_create":1,"offer_delete":-1,"token_new_page":1,"token_existing_page":0}[action]
 case("owner_count",f"before={before} action={action}",str(before+delta),str(exp))
# 13. sequence / remint arithmetic (uint32 wrap checks)
M=2**32
def seq_old(minted):
 return "tecMAX_SEQUENCE_REACHED" if minted+1>=M and (minted+1)%M<minted else str(minted)
# old code: next=tokenSeq+1 (uint32); if next<tokenSeq fail. tokenSeq=minted
for minted,exp in [(0,"0"),(1,"1"),(M-2,str(M-2)),(M-1,"tecMAX_SEQUENCE_REACHED")]:
 r="tecMAX_SEQUENCE_REACHED" if (minted+1)%M<minted else str(minted)
 case("sequence_old",f"minted={minted}",r,exp)
def seq_new(offset,minted):
 if (minted+1)%M==0: return "tecMAX_SEQUENCE_REACHED"
 seq=(offset+minted)%M
 if (seq+1)%M==0 or seq<offset: return "tecMAX_SEQUENCE_REACHED"
 return str(seq)
for off,minted,exp in [(100,0,"100"),(100,5,"105"),(0,0,"0"),(M-1,0,"tecMAX_SEQUENCE_REACHED"),
 (M-10,9,"tecMAX_SEQUENCE_REACHED"),(M-10,8,str(M-2)),(10,M-1,"tecMAX_SEQUENCE_REACHED")]:
 case("sequence_remint",f"offset={off} minted={minted}",seq_new(off,minted),exp)
# 14. transferable gate in offer preclaim (abstracted)
def transferable_gate(issuer_is_acct,flags,minter_is_acct):
 if not issuer_is_acct and not flags&TRANSFER and not minter_is_acct:
  return "tefNFTOKEN_IS_NOT_TRANSFERABLE"
 return "tesSUCCESS"
for args,exp in [((True,0,False),"tesSUCCESS"),((False,TRANSFER,False),"tesSUCCESS"),
 ((False,0,True),"tesSUCCESS"),((False,0,False),"tefNFTOKEN_IS_NOT_TRANSFERABLE"),
 ((False,BURN,False),"tefNFTOKEN_IS_NOT_TRANSFERABLE")]:
 case("transferable_gate",f"issuerAcct={args[0]} flags={args[1]} minter={args[2]}",
      transferable_gate(*args),exp)
print(f"nftoken_harness: cases={len(CASES)} failures={FAIL} distinct_digests={len(set(CASES))}")
assert len(set(CASES))==len(CASES), "duplicate case digests"
assert len(set(SEMANTIC))==len(SEMANTIC), "duplicate semantic cases"
print(f"nftoken_harness: semantic_cases={len(set(SEMANTIC))}")
assert FAIL==0, f"{FAIL} failures"
print("nftoken_harness: ALL CHECKS PASSED")
