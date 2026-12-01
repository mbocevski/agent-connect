- `webhook.restricted_callback_socket` sets the restricted tier's own webhook
  receiver: a tier group delivers its messages and events there and nowhere
  else, signed with `restricted-webhook-secret`, and the restricted token reads
  the tier's events from `GET /v0/events` by a sequence of their own.
