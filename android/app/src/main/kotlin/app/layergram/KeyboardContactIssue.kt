package app.layergram

internal enum class KeyboardContactIssue(val message: Int) {
  ADD(R.string.sk_add_contact),
  REVIEW(R.string.sk_review_contacts),
  CHOOSE(R.string.sk_choose_contacts),
  STORAGE(R.string.sk_check_storage);

  companion object {
    fun fromStatus(status: String): KeyboardContactIssue? = when (status) {
      "addContact" -> ADD
      "reviewContacts" -> REVIEW
      "chooseContacts" -> CHOOSE
      "checkStorage" -> STORAGE
      else -> null
    }
  }
}
