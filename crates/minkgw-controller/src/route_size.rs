//! What a compiled route takes in a message and in memory.
//!
//! The second can be many times the first: a header `a: b` is a few bytes in a
//! message, but two strings with an allocation each in memory.

use std::collections::HashMap;
use std::fmt;
use std::iter::Sum;
use std::ops::{Add, AddAssign, Mul, SubAssign};

use minkgw_types::proto::minkgw::config::v1::{
    CorsConfig, ExternalAuthConfig, GrpcRouteMatch, HeaderMatch, HeaderMutation, MirrorBackend,
    PathRule, QueryParamMatch, RedirectFilter, RouteConfig, UpstreamTlsConfig, UrlRewriteFilter,
    WeightedBackend,
};
use prost::Message;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Size {
    pub(crate) message: usize,
    pub(crate) memory: usize,
}

impl Size {
    pub(crate) const fn mib(message: usize, memory: usize) -> Self {
        const MIB: usize = 1024 * 1024;
        Self {
            message: message * MIB,
            memory: memory * MIB,
        }
    }

    pub(crate) fn of(route: &RouteConfig) -> Self {
        Self {
            message: route.encoded_len(),
            memory: size_of::<RouteConfig>() + route.heap_bytes(),
        }
    }

    /// About what a string takes, before there is one.
    pub(crate) fn of_text(text: &str) -> Self {
        Self {
            message: text.len() + 3,
            memory: size_of::<String>() + allocation(text.len()),
        }
    }

    pub(crate) fn fits(self, limit: Self) -> bool {
        #[cfg(all(test, not(coverage)))]
        let limit = crate::route_budget::limit_in_model(limit);
        self.message <= limit.message && self.memory <= limit.memory
    }
}

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mib = |bytes: usize| bytes / (1024 * 1024);
        let (message, memory) = (mib(self.message), mib(self.memory));
        write!(f, "{message} MiB, or {memory} MiB in memory")
    }
}

impl Add for Size {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self {
            message: self.message + other.message,
            memory: self.memory + other.memory,
        }
    }
}

impl AddAssign for Size {
    fn add_assign(&mut self, other: Self) {
        *self = *self + other;
    }
}

impl SubAssign for Size {
    fn sub_assign(&mut self, other: Self) {
        self.message -= other.message;
        self.memory -= other.memory;
    }
}

impl Mul<usize> for Size {
    type Output = Self;

    fn mul(self, copies: usize) -> Self {
        Self {
            message: self.message.saturating_mul(copies),
            memory: self.memory.saturating_mul(copies),
        }
    }
}

impl Sum for Size {
    fn sum<I: Iterator<Item = Self>>(sizes: I) -> Self {
        sizes.fold(Self::default(), Add::add)
    }
}

/// What an allocator takes from the system for `content` bytes: a header, and
/// steps of 16 bytes.
fn allocation(content: usize) -> usize {
    match content {
        0 => 0,
        _ => (content + 8).next_multiple_of(16).max(32),
    }
}

trait HeapBytes {
    /// What the allocations of the value take, without the value itself.
    fn heap_bytes(&self) -> usize;
}

impl HeapBytes for String {
    fn heap_bytes(&self) -> usize {
        allocation(self.capacity())
    }
}

impl<T: HeapBytes> HeapBytes for Option<T> {
    fn heap_bytes(&self) -> usize {
        self.as_ref().map_or(0, T::heap_bytes)
    }
}

impl<T: HeapBytes> HeapBytes for Vec<T> {
    fn heap_bytes(&self) -> usize {
        let items: usize = self.iter().map(T::heap_bytes).sum();
        allocation(self.capacity() * size_of::<T>()) + items
    }
}

impl HeapBytes for HashMap<String, String> {
    fn heap_bytes(&self) -> usize {
        if self.capacity() == 0 {
            return 0;
        }
        // The table has a power of two of places and fills at most 7 of 8.
        let places = (self.capacity() * 8 / 7).next_power_of_two();
        let items: usize = self
            .iter()
            .map(|(name, value)| name.heap_bytes() + value.heap_bytes())
            .sum();
        allocation(places * (size_of::<(String, String)>() + 1)) + items
    }
}

macro_rules! no_heap {
    ($($type:ty),*) => {
        $(impl HeapBytes for $type {
            fn heap_bytes(&self) -> usize {
                0
            }
        })*
    };
}

no_heap!(bool, u32, u64);

/// Adds up the fields of a message. One that is not listed does not compile.
macro_rules! message {
    ($type:ident { $($field:ident),* $(,)? }) => {
        impl HeapBytes for $type {
            fn heap_bytes(&self) -> usize {
                let Self { $($field),* } = self;
                0 $(+ $field.heap_bytes())*
            }
        }
    };
}

message!(RouteConfig {
    host,
    paths,
    service_name,
    port,
    max_retries,
    upstream_tls,
    protocol,
    request_headers,
    response_headers,
    header_matches,
    method_match,
    query_param_matches,
    redirect,
    url_rewrite,
    grpc_match,
    listener_name,
    weighted_backends,
    request_timeout_ms,
    backend_request_timeout_ms,
    cors,
    mirror_backends,
    listener_port,
    retry_codes,
    retry_backoff_ms,
    listener_hostname,
    gateway_namespace,
    gateway_name,
    service_namespace,
    unresolved_filter,
    route_hostname,
    external_auth_filters,
});

message!(ExternalAuthConfig {
    protocol,
    service_name,
    port,
    allowed_request_headers,
    allowed_response_headers,
    http_path_prefix,
    forward_body_max_size,
    fail_closed_invalid,
    service_namespace,
});

message!(PathRule { path, match_type });

message!(UpstreamTlsConfig {
    enabled,
    verify_cert,
    sni,
});

message!(HeaderMutation { add, remove, set });

message!(HeaderMatch {
    name,
    value,
    match_type,
});

message!(QueryParamMatch {
    name,
    value,
    match_type,
});

message!(RedirectFilter {
    scheme,
    hostname,
    port,
    path,
    path_type,
    status_code,
});

message!(UrlRewriteFilter {
    hostname,
    path,
    path_type,
});

message!(MirrorBackend {
    service_name,
    port,
    numerator,
    denominator,
    service_namespace,
});

message!(WeightedBackend {
    service_name,
    port,
    weight,
    request_headers,
    service_namespace,
    response_headers,
    unresolved_filter,
    url_rewrite,
});

message!(GrpcRouteMatch {
    service,
    method,
    match_type,
});

message!(CorsConfig {
    allow_origins,
    allow_methods,
    allow_headers,
    expose_headers,
    allow_credentials,
    max_age,
});
