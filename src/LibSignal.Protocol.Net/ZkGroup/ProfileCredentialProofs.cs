// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/crypto/proofs.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

internal static class ProfileCredentialProofs
{
    internal static readonly Statement Request = MakeRequest();
    internal static readonly Statement Issuance = MakeIssuance();
    internal static readonly Statement Presentation = MakePresentation();

    internal static Dictionary<string, RistrettoPoint> RequestPoints(RistrettoPoint key, AttributePoints d, AttributePoints e,
        ProfileKeyCommitment commitment)
    {
        var (g1, g2, g3) = ProfileKeyCommitment.Generators;
        return new(StringComparer.Ordinal)
        {
            ["Y"] = key, ["D1"] = d.First, ["E1"] = e.First, ["J3"] = commitment.J3, ["G_j3"] = g3,
            ["D2-J1"] = d.Second - commitment.J1, ["-G_j1"] = -g1,
            ["E2-J2"] = e.Second - commitment.J2, ["-G_j2"] = -g2,
        };
    }

    internal static Dictionary<string, RistrettoPoint> IssuancePoints(LegacyPublicKey key, ProfileKeyCredentialRequest request,
        LegacyBlindedCredential blinded, AttributePoints uid, RistrettoPoint expiration)
    {
        var points = LegacyProofs.IssuancePoints(key, request.PublicKey, blinded, 5);
        points.Add("D1", request.D.First);
        points.Add("D2", request.D.Second);
        points.Add("E1", request.E.First);
        points.Add("E2", request.E.Second);
        points.Add("M1", uid.First);
        points.Add("M2", uid.Second);
        points.Add("M5", expiration);
        return points;
    }

    internal static Dictionary<string, RistrettoPoint> PresentationPoints(LegacyPublicKey key, AttributePublicKey uidKey,
        AttributePublicKey profileKey, LegacyPresentationProof proof, RistrettoPoint z, AttributePoints uid, AttributePoints profile)
    {
        var points = proof.CorePoints(z, key.I);
        points.Add("A+B", uidKey.Point + profileKey.Point);
        points.Add("G_a1", Uid.Domain.FirstGenerator);
        points.Add("G_a2", Uid.Domain.SecondGenerator);
        points.Add("G_b1", ProfileKeyPoints.Domain.FirstGenerator);
        points.Add("G_b2", ProfileKeyPoints.Domain.SecondGenerator);
        points.Add("C_y2-E_A2", proof.Cy[1] - uid.Second);
        points.Add("-E_A1", -uid.First);
        points.Add("E_A1", uid.First);
        points.Add("C_y1", proof.Cy[0]);
        points.Add("C_y4-E_B2", proof.Cy[3] - profile.Second);
        points.Add("-E_B1", -profile.First);
        points.Add("E_B1", profile.First);
        points.Add("C_y3", proof.Cy[2]);
        points.Add("C_y5", proof.Cy[4]);
        points.Add("0", RistrettoPoint.Identity);
        for (int i = 0; i < proof.Cy.Length; i++)
            points.Add($"G_y{i + 1}", LegacySystem.Gy[i]);
        return points;
    }

    private static Statement MakeRequest()
    {
        var statement = new Statement();
        statement.Add("Y", ("y", "G"));
        statement.Add("D1", ("r1", "G"));
        statement.Add("E1", ("r2", "G"));
        statement.Add("J3", ("j3", "G_j3"));
        statement.Add("D2-J1", ("r1", "Y"), ("j3", "-G_j1"));
        statement.Add("E2-J2", ("r2", "Y"), ("j3", "-G_j2"));
        return statement;
    }

    private static Statement MakeIssuance()
    {
        var statement = new Statement();
        statement.Add("C_W", ("w", "G_w"), ("wprime", "G_wprime"));
        statement.Add("G_V-I", ("x0", "G_x0"), ("x1", "G_x1"), ("y1", "G_y1"), ("y2", "G_y2"),
            ("y3", "G_y3"), ("y4", "G_y4"), ("y5", "G_y5"));
        statement.Add("S1", ("y3", "D1"), ("y4", "E1"), ("rprime", "G"));
        statement.Add("S2", ("y3", "D2"), ("y4", "E2"), ("rprime", "Y"), ("w", "G_w"), ("x0", "U"),
            ("x1", "tU"), ("y1", "M1"), ("y2", "M2"), ("y5", "M5"));
        return statement;
    }

    private static Statement MakePresentation()
    {
        var statement = new Statement();
        statement.Add("Z", ("z", "I"));
        statement.Add("C_x1", ("t", "C_x0"), ("z0", "G_x0"), ("z", "G_x1"));
        statement.Add("A+B", ("a1", "G_a1"), ("a2", "G_a2"), ("b1", "G_b1"), ("b2", "G_b2"));
        statement.Add("C_y2-E_A2", ("z", "G_y2"), ("a2", "-E_A1"));
        statement.Add("E_A1", ("a1", "C_y1"), ("z1", "G_y1"));
        statement.Add("C_y4-E_B2", ("z", "G_y4"), ("b2", "-E_B1"));
        statement.Add("E_B1", ("b1", "C_y3"), ("z2", "G_y3"));
        statement.Add("0", ("z1", "I"), ("a1", "Z"));
        statement.Add("0", ("z2", "I"), ("b1", "Z"));
        statement.Add("C_y5", ("z", "G_y5"));
        return statement;
    }
}
