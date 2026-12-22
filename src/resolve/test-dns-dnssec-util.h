/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "dns-answer.h"
#include "dns-rr.h"

/* Builds an answer with a single NSEC RR for the specified name, whose type bitmap has the specified types. */
DnsAnswer *make_nsec_answer(const char *name, const uint16_t *types, size_t n_types, bool authenticated);

/* Hashes the name the way the NSEC3 RRs built here do, and returns the size of the hash. */
size_t nsec3_test_hash(const char *name, uint8_t *ret);

/* Adds one to the hash, or subtracts one, as a big endian number, i.e. returns the neighbour of the hash in
 * the order NSEC3 RRs are chained in. */
void nsec3_test_hash_step(uint8_t *hash, size_t size, bool up);

char *nsec3_test_owner(const uint8_t *hash, size_t size, const char *zone);

void answer_add_rr(DnsAnswer **answer, DnsResourceRecord *rr, bool authenticated);

/* An answer with the NSEC3 RR that matches the name, as it is in the zone of the parent of a delegation. */
DnsAnswer *make_nsec3_exact_answer(
                const char *name, const char *zone, const uint16_t *types, size_t n_types, bool authenticated);

/* An answer as for a DS lookup for a name in an opt-out zone that has no NSEC3 RR of its own: the NSEC3 RR
 * of the apex of the zone, which matches the closest encloser, and an NSEC3 RR that covers the name. Only
 * the latter has the opt-out flag set, if requested. */
DnsAnswer *make_nsec3_optout_answer(
                const char *name,
                const char *zone,
                bool covering_optout,
                bool apex_authenticated,
                bool covering_authenticated);
