- A program that takes messages from the Rust node's delivery queue through the
  Python binding no longer gets `storage: the node is stopped` in rare cases
  when the node stops during `DeliveryQueue.take`. It gets an empty batch, as
  documented, and `Node.is_open` is then false. No message was lost.
