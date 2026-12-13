# Postfiatd NFToken Mint and Offer Assessment

Pinned source: postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`. Inventory: [nftoken-inventory.md](nftoken-inventory.md).
Harness: `scripts/nftoken_harness.py`, 194 cases, 0 failures, 194 distinct
per-case SHA-256 digests. Amounts are exact rationals; C++ STAmount
rounding is not modelled bit-exactly (see Limitations).

## Findings

### C1

Six NFToken tx types codes 25-29 and 61 (Modify), gates NonFungibleTokensV1 except Modify featureDynamicNFT in macro. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/detail/transactions.macro#L335 (include/xrpl/protocol/detail/transactions.macro:335). Evidence: inventory transactions.

### C2

Transfer fee max 50000 = 50%, unit tenth of a basis point (1000=1%). Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/Protocol.h#L86 (include/xrpl/protocol/Protocol.h:86). Evidence: fee_conversion, mint_preflight.

### C3

Rate.h comment says fee 'in basis points' but impl fee*10000/1e9 = fee/100000, i.e. tenth-bp; comment unit is wrong by 10x. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/Rate.h#L96 (include/xrpl/protocol/Rate.h:96). Evidence: fee_conversion.

### C4

Non-zero transfer fee requires tfTransferable at mint, else temMALFORMED; >50000 temBAD_NFTOKEN_TRANSFER_FEE. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenMint.cpp#L88 (src/xrpld/app/tx/detail/NFTokenMint.cpp:88). Evidence: mint_preflight.

### C5

URI length 1..256 if present at mint and modify; absent allowed. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenMint.cpp#L103 (src/xrpld/app/tx/detail/NFTokenMint.cpp:103). Evidence: mint_preflight, modify_rules.

### C6

NFTokenID layout flags(2) fee(2) issuer(20) cipheredTaxon(4) serial(4) big-endian. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenMint.cpp#L134 (src/xrpld/app/tx/detail/NFTokenMint.cpp:134). Evidence: id_roundtrip.

### C7

Taxon cipher taxon XOR ((384160001*seq+2459) mod 2^32), reversible by same XOR. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/nft.h#L104 (include/xrpl/protocol/nft.h:104). Evidence: taxon_cipher.

### C8

Mint flag mask depends on fixRemoveNFTokenAutoTrustLine (tfTrustLine) and featureDynamicNFT (tfMutable): 4 combinations. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/TxFlags.h#L216 (include/xrpl/protocol/TxFlags.h:216). Evidence: mint_flag_mask.

### C9

Sell offer may ask zero native amount; buy offer zero or IOU zero is temBAD_AMOUNT; onlyXRP rejects IOU. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenUtils.cpp#L853 (src/xrpld/app/tx/detail/NFTokenUtils.cpp:853). Evidence: offer_create_preflight, offer_spot_*.

### C10

Owner field present iff buy offer; owner==account and destination==account malformed; expiration 0 temBAD_EXPIRATION. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenUtils.cpp#L871 (src/xrpld/app/tx/detail/NFTokenUtils.cpp:871). Evidence: offer_create_preflight.

### C11

Negative offer amount rejected only under fixNFTokenNegOffer; pre-fix sell negative passes preflight predicate. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenUtils.cpp#L847 (src/xrpld/app/tx/detail/NFTokenUtils.cpp:847). Evidence: offer_spot_neg_*.

### C12

Direct accept: issuer cut = amount*fee/100000, skipped if seller or buyer is issuer or cut zero; seller gets remainder. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp#L491 (src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp:491). Evidence: direct_accept_split.

### C13

Brokered accept order: broker cut first, issuer cut on remainder, seller last; seller minimum checked before issuer cut. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp#L557 (src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp:557). Evidence: brokered_accept, brokered_spot_*.

### C14

BrokerFee only in brokered mode and >0 in preflight; brokerFee>=buy amount or sell>buy-brokerFee is tecINSUFFICIENT_PAYMENT. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp#L53 (src/xrpld/app/tx/detail/NFTokenAcceptOffer.cpp:53). Evidence: accept_preflight, brokered_accept.

### C15

Cancel list 1..500, duplicates temMALFORMED; anyone may cancel expired, owner/destination may cancel, missing offer skipped. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenCancelOffer.cpp#L41 (src/xrpld/app/tx/detail/NFTokenCancelOffer.cpp:41). Evidence: cancel_preflight, cancel_permission.

### C16

Owner always burns; non-owner needs burnable flag and issuer-or-authorized-minter; issuer account missing still allows burnable burn by non-issuer (sle null skips minter check). Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenBurn.cpp#L52 (src/xrpld/app/tx/detail/NFTokenBurn.cpp:52). Evidence: burn_permission.

### C17

Under fixNonFungibleTokensV1_2 burn deletes at most 500 offers total, sell directory first; pre-fix burn is rejected tefTOO_BIG if combined buy+sell offers >500 (notTooManyOffers), otherwise deletes all. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenBurn.cpp#L101 (src/xrpld/app/tx/detail/NFTokenBurn.cpp:101). Evidence: burn_offer_deletion.

### C18

Modify requires mutable flag and issuer/minter; macro gate featureDynamicNFT plus checkExtraFeatures featureNonFungibleTokensV1_1 (both). Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenModify.cpp#L31 (src/xrpld/app/tx/detail/NFTokenModify.cpp:31). Evidence: modify_rules; gate citation-only.

### C19

Page max 32 tokens; merge only if combined <=32; owner count +1 only on new page, offer create +1 / delete -1. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/Protocol.h#L66 (include/xrpl/protocol/Protocol.h:66). Evidence: page_merge, page_count_lower_bound, owner_count.

### C20

Sequence: pre-remint serial=MintedNFTokens with wrap check; remint serial=FirstNFTokenSequence+minted with overflow checks. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenMint.cpp#L266 (src/xrpld/app/tx/detail/NFTokenMint.cpp:266). Evidence: sequence_old, sequence_remint.

### C21

Non-transferable token offer creation by non-issuer non-minter is tefNFTOKEN_IS_NOT_TRANSFERABLE. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenUtils.cpp#L938 (src/xrpld/app/tx/detail/NFTokenUtils.cpp:938). Evidence: transferable_gate.

### C22

deleteTokenOffer tests offer sfFlags against tfSellNFToken (tx flag) rather than lsfSellNFToken; same bit 0x1 so behaviour identical. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenUtils.cpp#L699 (src/xrpld/app/tx/detail/NFTokenUtils.cpp:699). Evidence: citation-only.

### C23

RPC account_nfts, nft_buy_offers, nft_sell_offers are USER role. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/rpc/detail/Handler.cpp#L93 (src/xrpld/rpc/detail/Handler.cpp:93). Evidence: inventory rpc.

### C24

Mint-with-offer fields gated by featureNFTokenMintOffer; mint creates sell offer only via shared create-offer code. Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenMint.cpp#L52 (src/xrpld/app/tx/detail/NFTokenMint.cpp:52). Evidence: citation-only.

## Limitations

- Exact-rational amount model, not bit-exact STAmount/Number rounding;
  extremely small transfer fees can round to zero in C++ (noted in
  Protocol.h) and that rounding boundary is not reproduced.
- Ledger-state predicates (trustlines, freezes, reserves, directory
  repair) are modelled only where stated; C18 gate, C22, C24 are
  citation-backed.
- Page model covers merge bound and owner-count deltas, not full
  page-link repair or suitable-page search.

## Additional citation ranges

- C3 impl: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/libxrpl/protocol/Rate2.cpp#L45-L48
- C5 modify URI: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenModify.cpp#L40-L44 ; bound https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/Protocol.h#L223
- C17 guard: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenUtils.cpp#L655-L678
- C18 missing issuer tecINTERNAL: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenModify.cpp#L64-L71
- C19 merge/count: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenUtils.cpp#L343-L344 and #L1091
- C20 arithmetic: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenMint.cpp#L233-L246 and #L277-L291
- C23 RPC: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/rpc/detail/Handler.cpp#L140-L141
- C24 shared creation: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/NFTokenMint.cpp#L331-L345
