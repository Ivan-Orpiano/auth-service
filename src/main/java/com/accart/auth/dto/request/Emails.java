package com.accart.auth.dto.request;

import java.util.Locale;

final class Emails {
    private Emails() {}

    static String normalize(String value) {
        return value == null ? null : value.strip().toLowerCase(Locale.ROOT);
    }
}
