using Google.Protobuf;
using System.Collections.Generic;
using System.Linq;

namespace libsignal.state
{
    /// <summary>
    /// A SessionRecord encapsulates the state of an ongoing session.</summary>
    public class SessionRecord
    {
        private static int ARCHIVED_STATES_MAX_LENGTH = 40;

        private SessionState sessionState = new SessionState();
        private LinkedList<SessionState> previousStates = new LinkedList<SessionState>();
        private bool fresh = false;

        /// <summary>
        /// Initializes a new, fresh instance of the <see cref="SessionRecord"/> class with an empty current session
        /// state and no previous session states.
        /// </summary>
        public SessionRecord()
        {
            this.fresh = true;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SessionRecord"/> class with the given current session state
        /// and no previous session states.
        /// </summary>
        /// <param name="sessionState">The current session state.</param>
        public SessionRecord(SessionState sessionState)
        {
            this.sessionState = sessionState;
            this.fresh = false;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SessionRecord"/> class from its serialized form, restoring the
        /// current session state and the archived previous session states.
        /// </summary>
        /// <param name="serialized">A record serialized with <see cref="serialize"/>.</param>
        /// <exception cref="InvalidProtocolBufferException">when the data is not a valid serialized record.</exception>
        public SessionRecord(byte[] serialized)
        {
            RecordStructure record = RecordStructure.Parser.ParseFrom(serialized);
            this.sessionState = new SessionState(record.CurrentSession);
            this.fresh = false;

            foreach (SessionStructure previousStructure in record.PreviousSessions)
            {
                previousStates.AddLast(new SessionState(previousStructure)); // add -> AddLast (java)
            }
        }

        /// <summary>
        /// Checks whether the current or one of the previous session states was set up with the given session
        /// version and Alice base key. Used to recognize a <see cref="libsignal.protocol.PreKeySignalMessage"/> that
        /// was already processed.
        /// </summary>
        /// <param name="version">The session version.</param>
        /// <param name="aliceBaseKey">The serialized base key Alice used to set up the session.</param>
        /// <returns>true if a matching session state exists, otherwise false.</returns>
        public bool hasSessionState(uint version, byte[] aliceBaseKey)
        {
            if (sessionState.getSessionVersion() == version && Enumerable.SequenceEqual(aliceBaseKey, sessionState.getAliceBaseKey()))
            {
                return true;
            }
            foreach (SessionState state in previousStates)
            {
                if (state.getSessionVersion() == version && Enumerable.SequenceEqual(aliceBaseKey, state.getAliceBaseKey()))
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// Gets the current session state.
        /// </summary>
        /// <returns>The current session state.</returns>
        public SessionState getSessionState()
        {
            return sessionState;
        }

        /// <returns>
        /// return the list of all currently maintained "previous" session states.</returns>
        public LinkedList<SessionState> getPreviousSessionStates()
        {
            return previousStates;
        }

        /// <summary>
        /// Removes all archived previous session states, the current session state stays.
        /// </summary>
        public void RemovePreviousSessionStates()
        {
            previousStates.Clear();
        }

        /// <summary>
        /// Checks whether this record was newly created and not set up from an existing session state or from
        /// serialized data.
        /// </summary>
        /// <returns>true if the record was created with the parameterless constructor, otherwise false.</returns>
        public bool isFresh()
        {
            return fresh;
        }

         /// <summary>
         /// Move the current SessionState into the list of "previous" session states,
         /// and replace the current SessionState with a fresh reset instance.</summary>
        public void archiveCurrentState()
        {
            promoteState(new SessionState());
        }

        /// <summary>
        /// Moves the current session state to the front of the previous session states and makes the given state the
        /// current one. Only the 40 most recent previous states are kept, the oldest one is dropped.
        /// </summary>
        /// <param name="promotedState">The session state that becomes the current one.</param>
        public void promoteState(SessionState promotedState)
        {
            this.previousStates.AddFirst(sessionState);
            this.sessionState = promotedState;
            if (previousStates.Count > ARCHIVED_STATES_MAX_LENGTH)
            {
                previousStates.RemoveLast();
            }
        }

        /// <summary>
        /// Replaces the current session state without archiving the previous one.
        /// </summary>
        /// <param name="sessionState">The new current session state.</param>
        public void setState(SessionState sessionState)
        {
            this.sessionState = sessionState;
        }

        /// <returns>
        /// Returns a serialized version of the current SessionRecord.</returns>
        public byte[] serialize()
        {
            List<SessionStructure> previousStructures = new List<SessionStructure>();
            foreach (SessionState previousState in previousStates)
            {
                previousStructures.Add(previousState.getStructure());
            }
            RecordStructure record = new RecordStructure
            {
                CurrentSession = sessionState.getStructure(),
            };
            record.PreviousSessions.AddRange(previousStructures);
            return record.ToByteArray();
        }
    }
}
