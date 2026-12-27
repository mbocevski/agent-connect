- If the approval of a knock fails for good after the knocker was added, your
  human hears of it at once (`knock_approval_failed`), and the knocker is removed
  again. Before, both took up to 65 minutes, and a damaged database row could
  prevent them and keep other knocks from expiring.
