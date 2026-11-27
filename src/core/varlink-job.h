/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "core-forward.h"

#define VARLINK_ERROR_JOB_NO_SUCH_JOB "io.systemd.Job.NoSuchJob"

int job_build_json(sd_json_variant **ret, const char *name, void *userdata);

int vl_method_list_jobs(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata);
int vl_method_cancel_job(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata);
int vl_method_clear_all_jobs(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata);
int vl_method_subscribe_jobs(sd_varlink *link, sd_json_variant *parameters, sd_varlink_method_flags_t flags, void *userdata);

void varlink_job_notify_subscribers(Job *j);
void varlink_job_unsubscribe(Manager *m, sd_varlink *link);
int varlink_job_serialize_subscribers(Manager *m, FILE *f);
void varlink_job_deserialize_subscriber(Manager *m, const char *id);
void varlink_job_detach_all_subscribers(Manager *m);
