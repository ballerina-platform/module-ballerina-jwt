/*
 *  Copyright (c) 2026 WSO2 LLC. (http://www.wso2.com).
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

package io.ballerina.stdlib.jwt.compiler.staticcodeanalyzer.jwtrules;

import io.ballerina.compiler.syntax.tree.SpecificFieldNode;
import io.ballerina.stdlib.jwt.compiler.staticcodeanalyzer.JwtFunctionContext;
import io.ballerina.stdlib.jwt.compiler.staticcodeanalyzer.ScanToolCompatibility;

import static io.ballerina.stdlib.jwt.compiler.staticcodeanalyzer.JwtAnalysisUtils.findField;
import static io.ballerina.stdlib.jwt.compiler.staticcodeanalyzer.JwtConstants.ALGORITHM;
import static io.ballerina.stdlib.jwt.compiler.staticcodeanalyzer.JwtConstants.ISSUE;
import static io.ballerina.stdlib.jwt.compiler.staticcodeanalyzer.JwtConstants.SIGNATURE_CONFIG;
import static io.ballerina.stdlib.jwt.compiler.staticcodeanalyzer.JwtRule.AVOID_WEAK_CIPHER_ALGORITHMS;

/**
 * Rule to detect a token issued with the {@code NONE} signing algorithm.
 * <p>
 * A token signed with {@code NONE} carries no signature at all, so anyone can assemble one with whatever claims they
 * like and it will be accepted as genuine. That removes authentication entirely rather than weakening it.
 * <p>
 * The algorithm is matched on the value it resolves to, so the constant, an alias of it and the literal the constant
 * stands for are all caught, and a same-named constant from an unrelated module is not.
 *
 * @since 2.15.0
 */
public class AvoidWeakCipherAlgorithmsRule implements JwtFunctionRule {

    private static final String MESSAGE =
            "The token is issued with `%s`, which leaves it unsigned.";
    private static final String HINT =
            "Replace `%s` with a strong signature algorithm, such as `RS256`.";
    private static final String NONE = "none";

    @Override
    public void analyze(JwtFunctionContext context) {
        context.getNestedConfigRecord(SIGNATURE_CONFIG)
                .flatMap(signatureConfig -> findField(signatureConfig, ALGORITHM))
                .flatMap(SpecificFieldNode::valueExpr)
                .filter(algorithm -> context.getStringValue(algorithm).filter(NONE::equals).isPresent())
                .map(ScanToolCompatibility::code)
                .ifPresent(algorithm -> context.reportIssue(context.getFunctionLocation(), getRuleId(), MESSAGE,
                        algorithm, HINT, algorithm));
    }

    @Override
    public int getRuleId() {
        return AVOID_WEAK_CIPHER_ALGORITHMS.getId();
    }

    @Override
    public boolean isApplicable(JwtFunctionContext context) {
        return ISSUE.equals(context.getFunctionName()) && context.hasConfigRecord();
    }
}
