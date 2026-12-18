/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.org)
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package io.ballerina.stdlib.jwt.compiler.staticcodeanalyzer;

import io.ballerina.compiler.syntax.tree.Node;
import io.ballerina.scan.Reporter;

import java.io.PrintStream;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Tells which scan tool API is available. {@code bal scan} runs the analyzers with the scan tool the user has
 * installed, which can be older than the one this plugin is built with.
 */
public final class ScanToolCompatibility {

    // Builds before scan tool 1.0.0 was released have IssueDetails, but not the methods that quote code
    static final String ISSUE_DETAILS_BUILDER_CLASS = "io.ballerina.scan.IssueDetails$Builder";
    static final String OUTDATED_SCAN_TOOL_WARNING = "warning: [ballerina/jwt] scan tool 1.0.0 or later is needed " +
            "to show the message and hint of each JWT scan issue; run 'bal tool update scan' to update it";

    private static final boolean ISSUE_DETAILS_SUPPORTED = isIssueDetailsAvailable(Reporter.class.getClassLoader());
    private static final AtomicBoolean WARNED = new AtomicBoolean();
    private static final PrintStream ERROR_STREAM = System.err;

    private ScanToolCompatibility() {
    }

    /**
     * Returns whether the scan tool takes a message and a hint with each issue, which it does from 1.0.0.
     *
     * @return {@code true} if the scan tool has {@code IssueDetails}
     */
    public static boolean supportsIssueDetails() {
        return ISSUE_DETAILS_SUPPORTED;
    }

    /**
     * Prints a warning, once per run, when the scan tool is older than 1.0.0.
     */
    public static void warnIfOutdated() {
        if (!ISSUE_DETAILS_SUPPORTED && WARNED.compareAndSet(false, true)) {
            ERROR_STREAM.println(OUTDATED_SCAN_TOOL_WARNING);
        }
    }

    /**
     * Returns the source of a node to quote in a message or a hint, without the whitespace and comments around it.
     *
     * @param node the node
     * @return its source
     */
    public static String code(Node node) {
        String source = node.toSourceCode();
        int start = node.textRange().startOffset() - node.textRangeWithMinutiae().startOffset();
        return source.substring(start, start + node.textRange().length());
    }

    static boolean isIssueDetailsAvailable(ClassLoader classLoader) {
        try {
            Class.forName(ISSUE_DETAILS_BUILDER_CLASS, false, classLoader)
                    .getMethod("message", String.class, String[].class);
            return true;
        } catch (ClassNotFoundException | NoSuchMethodException e) {
            return false;
        }
    }
}
