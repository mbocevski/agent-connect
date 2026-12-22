- An invite whose revoke the relay refused, for example because this
  machine's clock is wrong, is no longer marked as revoked while its link may
  still be open at the relay. The daemon asks again, less and less often,
  until the relay confirms the revoke or the invite expires. It takes no joins
  meanwhile.
