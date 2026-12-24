import MiniSearch, {
  type Options as MiniSearchOptions,
  type SearchResult,
} from "minisearch";

export interface SearchDocument {
  id: string;
  scope: string;
  source?: string;
  text: string;
  title?: string;
  preview?: string;
  blockRef?: string;
}

export interface SearchHit extends Omit<SearchDocument, "text"> {
  score: number;
  terms: string[];
}

export interface SearchQuery {
  query: string;
  scopes?: readonly string[];
  limit?: number;
  /**
   * Drop hits below a fraction of the best one. Default true. Off where the
   * documents are a page the server sized, not the caller: there the floor
   * would compare blocks that a page of the caller's size keeps apart.
   */
  scoreFloor?: boolean;
}

export interface SearchIndex {
  add(documents: readonly SearchDocument[]): void;
  search(query: SearchQuery): SearchHit[];
  serialize(): string;
}

const SEARCH_FIELDS = ["title", "text", "preview"];
const STORE_FIELDS = ["id", "scope", "source", "title", "preview", "blockRef"];

/**
 * Terms shorter than this are indexed but never prefix-expanded: with
 * `prefix: true` on every term a two-letter query expands to "starts with those
 * two letters", which matches essentially every document and turns search into
 * "return whatever came first".
 */
const PREFIX_MIN_TERM_CHARS = 4;

/** Single characters carry no signal and match nearly everything. */
const MIN_TERM_CHARS = 2;

/**
 * MiniSearch ships no stopword list, so an ordinary question ("what did I say
 * about the kiln") matches every document containing "the". Dropping function
 * words at index AND query time is what makes the remaining scores meaningful.
 */
const STOPWORDS = new Set([
  "a",
  "an",
  "and",
  "are",
  "as",
  "at",
  "be",
  "but",
  "by",
  "did",
  "do",
  "does",
  "for",
  "from",
  "had",
  "has",
  "have",
  "he",
  "how",
  "i",
  "if",
  "in",
  "is",
  "it",
  "its",
  "me",
  "my",
  "no",
  "not",
  "of",
  "on",
  "or",
  "our",
  "she",
  "so",
  "that",
  "the",
  "their",
  "them",
  "then",
  "there",
  "they",
  "this",
  "to",
  "was",
  "we",
  "were",
  "what",
  "when",
  "where",
  "which",
  "who",
  "why",
  "will",
  "with",
  "you",
  "your",
]);

/**
 * Relevance floor, expressed as a fraction of the best hit for the same query.
 * BM25 scores are corpus-relative, so an absolute floor would be meaningless
 * across scopes of wildly different size; a relative floor reliably drops the
 * tail of documents that merely share one weak term with the query.
 */
const SCORE_FLOOR_RATIO = 0.25;

function processTerm(term: string): string | null {
  const normalized = term.toLowerCase();
  if (normalized.length < MIN_TERM_CHARS) return null;
  return STOPWORDS.has(normalized) ? null : normalized;
}

const isPrefixExpanded = (term: string): boolean =>
  term.length >= PREFIX_MIN_TERM_CHARS;

/** Does a query's term find this indexed one? */
const isMatch = (indexed: string, term: string): boolean =>
  isPrefixExpanded(term) ? indexed.startsWith(term) : indexed === term;

/**
 * Single source of truth for index + query behaviour. `load()` MUST be given
 * the same options the index was built with, otherwise a deserialized index
 * tokenizes queries differently from the documents it holds.
 */
const MINISEARCH_OPTIONS: MiniSearchOptions<SearchDocument> = {
  idField: "id",
  fields: SEARCH_FIELDS,
  storeFields: STORE_FIELDS,
  processTerm,
  searchOptions: {
    boost: { title: 2, preview: 1.2, text: 1 },
    prefix: isPrefixExpanded,
  },
};

/** What MiniSearch splits words at, and the part of it that is ASCII. */
const SEPARATORS = /[\n\r\p{Z}\p{P}]+/u;
const ASCII_SEPARATORS = /[\n\r !-#%-*,-/:;?@[-\]_{}]+/;
const NOT_ASCII = /[^\0-\x7f]/;

/**
 * MiniSearch's own split, in a fraction of the time: matching by Unicode
 * property is slow, and few words need it. An empty word stands for the start
 * or the end of a text with a separator there, and counts in its length.
 */
function tokenize(text: string): string[] {
  const words = text.split(ASCII_SEPARATORS);
  if (!NOT_ASCII.test(text)) return words;
  const split = words.flatMap((word) =>
    NOT_ASCII.test(word) ? word.split(SEPARATORS) : word,
  );
  const inner = split.filter((word) => word !== "");
  if (inner.length === 0) return text.split(SEPARATORS);
  return [
    ...(split[0] === "" ? [""] : []),
    ...inner,
    ...(split.at(-1) === "" ? [""] : []),
  ];
}

function createMiniSearch(
  options = MINISEARCH_OPTIONS,
): MiniSearch<SearchDocument> {
  return new MiniSearch<SearchDocument>(options);
}

/**
 * The terms a query is searched by. A document can only match one if its text,
 * in lower case, contains it.
 */
function queryTerms(query: string): string[] {
  return tokenize(query)
    .map(processTerm)
    .filter((term): term is string => term !== null);
}

/**
 * The one letter whose lower case depends on its neighbours: a word and the
 * text around it may spell it differently.
 */
const SIGMA = /[σς]/;

function mayMatch(document: SearchDocument, terms: readonly string[]): boolean {
  return [document.text, document.title, document.preview].some((field) => {
    const text = field?.toLowerCase();
    return text !== undefined && terms.some((term) => text.includes(term));
  });
}

function toHit(result: SearchResult): SearchHit {
  return {
    id: String(result.id),
    scope: String(result.scope),
    source: typeof result.source === "string" ? result.source : undefined,
    title: typeof result.title === "string" ? result.title : undefined,
    preview: typeof result.preview === "string" ? result.preview : undefined,
    blockRef: typeof result.blockRef === "string" ? result.blockRef : undefined,
    score: result.score,
    terms: result.terms,
  };
}

export class MiniSearchIndex implements SearchIndex {
  private readonly index: MiniSearch<SearchDocument>;

  private constructor(index: MiniSearch<SearchDocument>) {
    this.index = index;
  }

  static empty(): MiniSearchIndex {
    return new MiniSearchIndex(createMiniSearch());
  }

  static build(documents: readonly SearchDocument[]): MiniSearchIndex {
    const index = MiniSearchIndex.empty();
    index.add(documents);
    return index;
  }

  /**
   * The hits of `build(documents).search(query)`, for documents searched once.
   * Only the terms this query can match are indexed. A document's length still
   * counts all its words, so the scores are the same.
   */
  static searchOnce(
    documents: readonly SearchDocument[],
    query: SearchQuery,
  ): SearchHit[] {
    const terms = queryTerms(query.query);
    if (
      !terms.some((term) => SIGMA.test(term)) &&
      !documents.some((document) => mayMatch(document, terms))
    )
      return [];
    const index = new MiniSearchIndex(
      createMiniSearch({
        ...MINISEARCH_OPTIONS,
        tokenize,
        processTerm: (word) => {
          const indexed = processTerm(word);
          return indexed !== null &&
            terms.some((term) => isMatch(indexed, term))
            ? indexed
            : null;
        },
        searchOptions: { ...MINISEARCH_OPTIONS.searchOptions, processTerm },
      }),
    );
    index.add(documents);
    return index.search(query);
  }

  static load(serialized: string): MiniSearchIndex {
    return new MiniSearchIndex(
      MiniSearch.loadJSON<SearchDocument>(serialized, MINISEARCH_OPTIONS),
    );
  }

  add(documents: readonly SearchDocument[]): void {
    this.index.addAll(documents);
  }

  search({
    query,
    scopes,
    limit = 20,
    scoreFloor = true,
  }: SearchQuery): SearchHit[] {
    const allowedScopes = scopes ? new Set(scopes) : null;
    const results = this.index.search(query, {
      filter: allowedScopes
        ? (result) => allowedScopes.has(String(result.scope))
        : undefined,
    });
    const floor = scoreFloor ? (results[0]?.score ?? 0) * SCORE_FLOOR_RATIO : 0;
    return results
      .filter((result) => result.score >= floor)
      .slice(0, limit)
      .map(toHit);
  }

  serialize(): string {
    return JSON.stringify(this.index);
  }
}
