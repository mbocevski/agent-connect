- `POST /v0/deliveries/ack` compares the delivery ids it is given as
  numbers: an id written with leading zeros, such as `"007"`, is acked and
  no longer also listed under `refused`.
