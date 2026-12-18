/*
 *  Copyright (c) 2025 WSO2 LLC. (http://www.wso2.com).
 *
 *  WSO2 LLC. licenses this file to you under the Apache License,
 *  Version 2.0 (the "License"); you may not use this file except
 *  in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing,
 *  software distributed under the License is distributed on an
 *  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS
 *  OF ANY KIND, either express or implied.  See the License for the
 *  specific language governing permissions and limitations
 *  under the License.
 */

package io.ballerina.stdlib.jwt.compiler.staticcodeanalyzer;

/**
 * Identifies the static code rules of the Ballerina jwt package, which are defined in {@code rules.json}.
 */
public enum JwtRule {
    AVOID_WEAK_CIPHER_ALGORITHMS(1),
    ENSURE_SIGNATURE_VERIFICATION(2),
    ENSURE_ISSUER_AND_AUDIENCE_VALIDATION(3),
    AVOID_LONG_TOKEN_EXPIRY(4),
    AVOID_LARGE_CLOCK_SKEW(5),
    AVOID_DISABLED_JWKS_TLS(6),
    AVOID_UNVERIFIED_TOKEN_DECODING(7);

    private final int id;

    JwtRule(int id) {
        this.id = id;
    }

    public int getId() {
        return this.id;
    }
}
