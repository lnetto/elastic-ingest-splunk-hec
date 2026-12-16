package org.elasticsearch.ingest;

/** Builds what a failing ingest processor raises; its constructor is package-private. */
public final class IngestFailures {

    static {
        // Elasticsearch exceptions log from their static initializer: give them a logger outside a node
        org.elasticsearch.common.logging.LogConfigurator.configureESLogging();
    }

    private IngestFailures() {}

    public static IngestProcessorException processorFailed(Exception cause) {
        return new IngestProcessorException(cause);
    }
}
