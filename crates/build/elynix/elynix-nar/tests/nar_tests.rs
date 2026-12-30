//! Integration tests for `elynix-nar`.

use elynix_nar::{
    DirEntry, NarError, NarLimits, NarNode, decode_nar, decode_nar_with_limits, encode_nar,
    encoded_nar_len, hash_nar_node,
};

#[test]
fn nar_roundtrip_tree_and_hash_matches_encode() {
    let tree = NarNode::Directory {
        entries: vec![
            DirEntry {
                name: b"bin".to_vec(),
                node: NarNode::Directory {
                    entries: vec![DirEntry {
                        name: b"run".to_vec(),
                        node: NarNode::Regular {
                            executable: true,
                            contents: b"#!/bin/sh\necho ok\n".to_vec(),
                        },
                    }],
                },
            },
            DirEntry {
                name: b"link".to_vec(),
                node: NarNode::Symlink {
                    target: b"bin/run".to_vec(),
                },
            },
            DirEntry {
                name: b"readme".to_vec(),
                node: NarNode::Regular {
                    executable: false,
                    contents: b"hi".to_vec(),
                },
            },
        ],
    };

    let bytes = encode_nar(&tree).unwrap();
    let expected_len = encoded_nar_len(&tree).unwrap();
    let stats = hash_nar_node(&tree).unwrap();
    assert_eq!(expected_len as usize, bytes.len());
    assert_eq!(stats.byte_len as usize, bytes.len());
    assert_eq!(stats.sha256, elynix_compat::Sha256::digest(&bytes));
    assert_eq!(decode_nar(&bytes).unwrap(), tree);

    // Exercise >128 B non-stack token path in write_token and exact 8-byte alignment.
    let big = NarNode::Regular {
        executable: false,
        contents: (0..256u16).map(|i| (i & 0xff) as u8).collect(),
    };
    let big_bytes = encode_nar(&big).unwrap();
    assert_eq!(encoded_nar_len(&big).unwrap() as usize, big_bytes.len());
    assert_eq!(decode_nar(&big_bytes).unwrap(), big);
    assert_eq!(
        hash_nar_node(&big).unwrap().sha256,
        elynix_compat::Sha256::digest(&big_bytes)
    );
}

#[test]
fn nar_rejects_malformed_inputs() {
    // Non-zero padding byte.
    let mut bytes = encode_nar(&NarNode::Regular {
        executable: false,
        contents: b"a".to_vec(),
    })
    .unwrap();
    let last_pad = bytes.iter().rposition(|&b| b == b'a').unwrap() + 1;
    bytes[last_pad] = 1;
    assert_eq!(decode_nar(&bytes), Err(NarError::NonZeroPadding));

    // Trailing bytes.
    let mut trailing = encode_nar(&NarNode::Symlink {
        target: b"x".to_vec(),
    })
    .unwrap();
    trailing.push(0);
    assert_eq!(decode_nar(&trailing), Err(NarError::TrailingBytes));

    // Unsorted / duplicate entries.
    let dup = NarNode::Directory {
        entries: vec![
            DirEntry {
                name: b"a".to_vec(),
                node: NarNode::Symlink {
                    target: b"1".to_vec(),
                },
            },
            DirEntry {
                name: b"a".to_vec(),
                node: NarNode::Symlink {
                    target: b"2".to_vec(),
                },
            },
        ],
    };
    assert!(matches!(
        encode_nar(&dup),
        Err(NarError::UnsortedOrDuplicateEntry { .. })
    ));

    // Traversal entry name.
    let trav = NarNode::Directory {
        entries: vec![DirEntry {
            name: b"../evil".to_vec(),
            node: NarNode::Symlink {
                target: b"1".to_vec(),
            },
        }],
    };
    assert!(matches!(
        encode_nar(&trav),
        Err(NarError::InvalidEntryName(_))
    ));

    // Depth limit.
    let nested = NarNode::Directory {
        entries: vec![DirEntry {
            name: b"d".to_vec(),
            node: NarNode::Regular {
                executable: false,
                contents: vec![],
            },
        }],
    };
    let enc = encode_nar(&nested).unwrap();
    assert_eq!(
        decode_nar_with_limits(
            &enc,
            NarLimits {
                max_node_bytes: 1024,
                max_entries: 16,
                max_depth: 0,
            }
        ),
        Err(NarError::DepthExceeded)
    );
}
